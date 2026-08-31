# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Control-plane protocol for an independently custodied Nano 3 USB fixture.

The ordinary flash host must never receive a KBURN transport from this API.
It submits a short-lived, requester-signed content-addressed job to a pinned
fixture endpoint and verifies a fixture-signed terminal response.  The target
USB cable is a deployment property of the independent fixture, not a fact this
module can prove.

This protocol intentionally grants no host-side contact or mutation authority.
It is the software contract for the missing fixture agent; the destructive
runtime allowlist remains empty until that agent, its trust profile, and the
physical custody boundary are qualified.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import ssl
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Dict, Iterable, Mapping, Tuple
from urllib.parse import urlsplit

import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_FIXTURE_MUTATION_REQUEST_SCHEMA = (
    "dcent.nano3.fixture-mutation-request.v1"
)
NANO3_FIXTURE_MUTATION_RESPONSE_SCHEMA = (
    "dcent.nano3.fixture-mutation-response.v1"
)
NANO3_FIXTURE_MUTATION_MODE = "independent-fixture-usb-proxy-v1"
NANO3_FIXTURE_MUTATION_CONTENT_SOURCE = "fixture-content-addressed-store-v1"
NANO3_FIXTURE_MUTATION_ENDPOINT_PATH = "/v1/nano3/mutations"
NANO3_FIXTURE_MUTATION_EXECUTION_PROFILE = (
    "nano3-rootfs-recovery-first-r1"
)
NANO3_FIXTURE_MUTATION_MAX_REQUEST_BYTES = 256 * 1024
NANO3_FIXTURE_MUTATION_MAX_RESPONSE_BYTES = 128 * 1024
NANO3_FIXTURE_MUTATION_MAX_TTL_S = 30
NANO3_FIXTURE_MUTATION_MAX_FUTURE_SKEW_S = 5
NANO3_FIXTURE_MUTATION_TRANSPORT_TIMEOUT_S = 45
NANO3_FIXTURE_MUTATION_PUBLIC_KEY_BYTES = 32
NANO3_FIXTURE_MUTATION_SIGNATURE_BYTES = 64
NANO3_FIXTURE_MUTATION_REQUEST_MEDIA_TYPE = (
    "application/vnd.dcent.nano3.fixture-mutation-request+json"
)
NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE = (
    "application/vnd.dcent.nano3.fixture-mutation-response+json"
)
NANO3_FIXTURE_MUTATION_REQUEST_SIGNATURE_HEADER = (
    "X-DCENT-Requester-Signature"
)
NANO3_FIXTURE_MUTATION_RESPONSE_SIGNATURE_HEADER = (
    "X-DCENT-Fixture-Signature"
)

NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES: Tuple[str, ...] = (
    "candidate-image",
    "rollback-image",
    "loader",
    "fixture-erase-boundary-record",
    "fixture-erase-boundary-signature",
    "fixture-erase-boundary-observer-public-key",
    "fixture-erase-boundary-input-bundle",
)
NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES: Mapping[str, str] = (
    MappingProxyType(
        {
            "candidate-image": "application/octet-stream",
            "rollback-image": "application/octet-stream",
            "loader": "application/octet-stream",
            "fixture-erase-boundary-record": (
                "application/vnd.dcent.nano3.fixture-erase-boundary+json"
            ),
            "fixture-erase-boundary-signature": (
                "application/vnd.dcent.ed25519-signature"
            ),
            "fixture-erase-boundary-observer-public-key": (
                "application/vnd.dcent.ed25519-public-key"
            ),
            "fixture-erase-boundary-input-bundle": (
                "application/vnd.dcent.nano3.fixture-erase-boundary-input-bundle+json"
            ),
        }
    )
)
NANO3_FIXTURE_MUTATION_ARTIFACT_MAX_BYTES: Mapping[str, int] = MappingProxyType(
    {
        "candidate-image": 128 * 1024 * 1024,
        "rollback-image": 128 * 1024 * 1024,
        "loader": 8 * 1024 * 1024,
        "fixture-erase-boundary-record": 512 * 1024,
        "fixture-erase-boundary-signature": 64,
        "fixture-erase-boundary-observer-public-key": 32,
        "fixture-erase-boundary-input-bundle": 16 * 1024 * 1024,
    }
)

NANO3_FIXTURE_MUTATION_PRESERVED_RANGES: Tuple[Tuple[str, int, int], ...] = (
    ("factory-boot-chain", 0x00000000, 0x01400000),
    ("factory-app-slots", 0x04400000, 0x02000000),
    ("persistent-data", 0x06400000, 0x01C00000),
)

NANO3_FIXTURE_MUTATION_OUTCOMES = frozenset(
    {
        "completed",
        "refused-before-usb",
        "refused-before-mutation",
        "uncertain-after-mutation-latch",
    }
)

_PRE_MUTATION_STAGES: Tuple[str, ...] = (
    "usb-owned-by-fixture",
    "bootrom-verified",
    "loader-attested",
    "fingerprint-verified",
    "global-nonce-consumed",
    "fixture-boundary-reverified",
)
NANO3_FIXTURE_MUTATION_COMPLETED_STAGES: Tuple[str, ...] = (
    *_PRE_MUTATION_STAGES,
    "mutation-latch-crossed",
    "rootfs-2-erased",
    "rootfs-2-written",
    "rootfs-2-readback-verified",
    "rootfs-1-erased",
    "rootfs-1-written",
    "rootfs-1-readback-verified",
    "reboot-issued",
)

_MAX_INTEGER = 0x7FFF_FFFF_FFFF_FFFF


class Nano3FixtureMutationProtocolError(RuntimeError):
    """A fixture mutation request or response failed closed."""


@dataclass(frozen=True)
class Nano3FixtureMutationEndpointProfile:
    endpoint_url: str
    fixture_asset_id: str
    fixture_key_id: str
    fixture_public_key: bytes
    tls_server_spki_sha256: str
    controller_firmware_sha256: str
    requester_key_id: str
    requester_public_key: bytes


@dataclass(frozen=True)
class Nano3FixtureMutationArtifact:
    role: str
    media_type: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class Nano3FixtureMutationWriteStep:
    slot: str
    offset: int
    size_bytes: int
    candidate_offset: int
    payload_sha256: str


@dataclass(frozen=True)
class Nano3FixtureMutationRequest:
    request_id: str
    profile_sha256: str
    fixture_asset_id: str
    fixture_key_id: str
    controller_firmware_sha256: str
    session_id: str
    host_challenge: str
    permit_operation_nonce: str
    global_consumption_receipt_sha256: str
    fixture_erase_boundary_sha256: str
    expected_fixture_counter: int
    artifacts: Tuple[Nano3FixtureMutationArtifact, ...]
    write_steps: Tuple[Nano3FixtureMutationWriteStep, ...]
    issued_at_utc: int
    expires_at_utc: int
    requester_key_id: str


@dataclass(frozen=True)
class Nano3FixtureMutationResponse:
    response_id: str
    request_id: str
    request_sha256: str
    profile_sha256: str
    fixture_asset_id: str
    fixture_key_id: str
    controller_firmware_sha256: str
    session_id: str
    host_challenge: str
    previous_fixture_counter: int
    fixture_counter: int
    outcome: str
    mutation_latch_crossed: bool
    stages: Tuple[str, ...]
    readback_sha256: Tuple[Tuple[str, str], ...]
    issued_at_utc: int


@dataclass(frozen=True)
class Nano3FixtureMutationSubmission:
    request: Nano3FixtureMutationRequest
    response: Nano3FixtureMutationResponse
    request_sha256: str
    response_sha256: str
    fixture_public_key_sha256: str
    tls_server_spki_sha256: str
    physical_fixture_proven: bool = field(default=False, init=False)
    independent_usb_custody_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    counter_durability_proven: bool = field(default=False, init=False)
    authorizes_host_device_contact: bool = field(default=False, init=False)
    authorizes_host_erase: bool = field(default=False, init=False)
    authorizes_host_mutation: bool = field(default=False, init=False)
    host_usb_transport: None = field(default=None, init=False)


@dataclass(frozen=True)
class Nano3FixtureMutationWireResponse:
    record_bytes: bytes
    signature: bytes
    peer_tls_spki_sha256: str


Nano3FixtureMutationTransport = Callable[
    [str, bytes, bytes, int], Nano3FixtureMutationWireResponse
]


def _canonical(value: Mapping[str, object], context: str) -> bytes:
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (RecursionError, TypeError, ValueError) as exc:
        raise Nano3FixtureMutationProtocolError(
            f"{context} cannot be serialized canonically: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def _duplicate_rejector(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureMutationProtocolError(
                f"fixture mutation record repeats JSON key {key!r}"
            )
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3FixtureMutationProtocolError(
        f"fixture mutation record contains non-integer number {value!r}"
    )


def _load_canonical(raw: bytes, maximum: int, context: str) -> Dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise Nano3FixtureMutationProtocolError(
            f"{context} must be bounded immutable bytes"
        )
    try:
        decoded = raw.decode("ascii")
        value = json.loads(
            decoded,
            object_pairs_hook=_duplicate_rejector,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3FixtureMutationProtocolError:
        raise
    except (
        UnicodeDecodeError,
        RecursionError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        raise Nano3FixtureMutationProtocolError(
            f"{context} is invalid JSON: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise Nano3FixtureMutationProtocolError(f"{context} root must be an object")
    if _canonical(value, context) != raw:
        raise Nano3FixtureMutationProtocolError(
            f"{context} is not canonical deterministic ASCII JSON"
        )
    return value


def _keys(value: Mapping[str, object], expected: set[str], context: str) -> None:
    if set(value) != expected:
        raise Nano3FixtureMutationProtocolError(
            f"{context} requires exactly {sorted(expected)}"
        )


def _mapping(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3FixtureMutationProtocolError(f"{context} must be an object")
    return value


def _tuple(value: object, context: str) -> tuple[object, ...]:
    if not isinstance(value, list):
        raise Nano3FixtureMutationProtocolError(f"{context} must be an array")
    return tuple(value)


def _token(value: object, context: str, maximum: int = 128) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= maximum
        or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-" for character in value)
        or value[0] in ".:-"
        or value[-1] in ".:-"
    ):
        raise Nano3FixtureMutationProtocolError(
            f"{context} must be bounded non-placeholder ASCII"
        )
    lowered = value.lower()
    if any(marker in lowered for marker in ("dummy", "example", "placeholder", "unapproved", "unknown")):
        raise Nano3FixtureMutationProtocolError(f"{context} contains a placeholder marker")
    return value


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureMutationProtocolError(
            f"{context} must be a nonzero lowercase SHA-256"
        )
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureMutationProtocolError(f"{context} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureMutationProtocolError(f"{context} must be a UUID") from exc
    if str(parsed) != value or parsed.int == 0:
        raise Nano3FixtureMutationProtocolError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _integer(value: object, context: str, *, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= _MAX_INTEGER:
        raise Nano3FixtureMutationProtocolError(
            f"{context} must be an integer in [{minimum}, {_MAX_INTEGER}]"
        )
    return value


def _boolean(value: object, context: str) -> bool:
    if type(value) is not bool:
        raise Nano3FixtureMutationProtocolError(f"{context} must be boolean")
    return value


def _validate_public_key(value: bytes, context: str) -> bytes:
    if type(value) is not bytes or len(value) != NANO3_FIXTURE_MUTATION_PUBLIC_KEY_BYTES:
        raise Nano3FixtureMutationProtocolError(
            f"{context} must be exactly {NANO3_FIXTURE_MUTATION_PUBLIC_KEY_BYTES} bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(value)
    except ValueError as exc:
        raise Nano3FixtureMutationProtocolError(f"{context} is invalid") from exc
    return value


def _validate_signature(value: bytes, context: str) -> bytes:
    if type(value) is not bytes or len(value) != NANO3_FIXTURE_MUTATION_SIGNATURE_BYTES:
        raise Nano3FixtureMutationProtocolError(
            f"{context} must be exactly {NANO3_FIXTURE_MUTATION_SIGNATURE_BYTES} bytes"
        )
    return value


def _key_id(value: object, public_key: bytes, context: str) -> str:
    expected = "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()
    key_id = _token(value, context)
    if key_id != expected:
        raise Nano3FixtureMutationProtocolError(
            f"{context} does not name the exact Ed25519 public key"
        )
    return key_id


def _validate_endpoint_url(value: str) -> str:
    if type(value) is not str or len(value) > 512:
        raise Nano3FixtureMutationProtocolError(
            "fixture endpoint URL must be bounded text"
        )
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path != NANO3_FIXTURE_MUTATION_ENDPOINT_PATH
    ):
        raise Nano3FixtureMutationProtocolError(
            "fixture endpoint must be an exact credential-free HTTPS mutation path"
        )
    hostname = parsed.hostname.rstrip(".").lower()
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise Nano3FixtureMutationProtocolError(
            "fixture endpoint must not resolve by the localhost name"
        )
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None and (address.is_loopback or address.is_unspecified):
        raise Nano3FixtureMutationProtocolError(
            "fixture endpoint must not be loopback or unspecified"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise Nano3FixtureMutationProtocolError("fixture endpoint port is invalid") from exc
    if port is not None and not 1 <= port <= 65535:
        raise Nano3FixtureMutationProtocolError("fixture endpoint port is invalid")
    return value


def _tls_file(value: str | Path, context: str, *, private: bool = False) -> Path:
    if not isinstance(value, (str, Path)):
        raise Nano3FixtureMutationProtocolError(f"{context} must be an exact path")
    path = Path(value)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise Nano3FixtureMutationProtocolError(
            f"{context} must be an absolute regular non-symlink file"
        )
    if private and os.name != "nt" and path.stat().st_mode & 0o077:
        raise Nano3FixtureMutationProtocolError(
            f"{context} must not be accessible by group or other users"
        )
    return path


def nano3_fixture_mutation_tls_spki_sha256(certificate_der: bytes) -> str:
    """Hash the exact DER SubjectPublicKeyInfo from a TLS leaf certificate."""

    if type(certificate_der) is not bytes or not certificate_der:
        raise Nano3FixtureMutationProtocolError(
            "fixture TLS peer certificate must be nonempty DER bytes"
        )
    try:
        certificate = x509.load_der_x509_certificate(certificate_der)
        spki = certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureMutationProtocolError(
            "fixture TLS peer certificate is invalid DER"
        ) from exc
    return hashlib.sha256(spki).hexdigest()


def _response_tls_spki_sha256(response: httpx.Response) -> str:
    stream = response.extensions.get("network_stream")
    get_extra_info = getattr(stream, "get_extra_info", None)
    if not callable(get_extra_info):
        raise Nano3FixtureMutationProtocolError(
            "fixture HTTPS transport did not expose its TLS peer"
        )
    ssl_object = get_extra_info("ssl_object")
    getpeercert = getattr(ssl_object, "getpeercert", None)
    if not callable(getpeercert):
        raise Nano3FixtureMutationProtocolError(
            "fixture HTTPS transport did not expose its TLS certificate"
        )
    certificate_der = getpeercert(binary_form=True)
    return nano3_fixture_mutation_tls_spki_sha256(certificate_der)


def build_nano3_fixture_mutation_https_transport(
    *,
    ca_bundle_path: str | Path,
    client_certificate_path: str | Path,
    client_private_key_path: str | Path,
) -> Nano3FixtureMutationTransport:
    """Build a no-redirect TLS-1.3/mTLS transport with explicit peer SPKI.

    The returned callable transports only signed control records.  It owns no
    USB object and cannot mutate a target connected to the ordinary host.
    """

    ca_path = _tls_file(ca_bundle_path, "fixture CA bundle")
    certificate_path = _tls_file(
        client_certificate_path, "fixture client certificate"
    )
    private_key_path = _tls_file(
        client_private_key_path, "fixture client private key", private=True
    )
    try:
        context = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH,
            cafile=str(ca_path),
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(
            certfile=str(certificate_path),
            keyfile=str(private_key_path),
        )
    except (OSError, ssl.SSLError) as exc:
        raise Nano3FixtureMutationProtocolError(
            f"fixture mTLS material cannot be loaded: {exc}"
        ) from exc

    def transport(
        endpoint_url: str,
        record_bytes: bytes,
        signature: bytes,
        timeout_s: int,
    ) -> Nano3FixtureMutationWireResponse:
        endpoint = _validate_endpoint_url(endpoint_url)
        if type(record_bytes) is not bytes or not (
            0 < len(record_bytes) <= NANO3_FIXTURE_MUTATION_MAX_REQUEST_BYTES
        ):
            raise Nano3FixtureMutationProtocolError(
                "fixture HTTPS request record is not bounded immutable bytes"
            )
        request_signature = _validate_signature(
            signature, "fixture HTTPS request signature"
        )
        timeout = _integer(timeout_s, "fixture HTTPS timeout", minimum=1)
        headers = {
            "Accept": NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE,
            "Accept-Encoding": "identity",
            "Content-Type": NANO3_FIXTURE_MUTATION_REQUEST_MEDIA_TYPE,
            NANO3_FIXTURE_MUTATION_REQUEST_SIGNATURE_HEADER: base64.b64encode(
                request_signature
            ).decode("ascii"),
        }
        try:
            with httpx.Client(
                verify=context,
                follow_redirects=False,
                trust_env=False,
                timeout=timeout,
            ) as client:
                with client.stream(
                    "POST", endpoint, content=record_bytes, headers=headers
                ) as response:
                    if response.status_code != 200:
                        raise Nano3FixtureMutationProtocolError(
                            "fixture HTTPS endpoint returned unsigned/nonterminal "
                            f"HTTP status {response.status_code}"
                        )
                    content_type = response.headers.get("Content-Type", "").split(
                        ";", 1
                    )[0]
                    if content_type != NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE:
                        raise Nano3FixtureMutationProtocolError(
                            "fixture HTTPS response has the wrong media type"
                        )
                    content_encoding = response.headers.get(
                        "Content-Encoding", "identity"
                    ).lower()
                    if content_encoding != "identity":
                        raise Nano3FixtureMutationProtocolError(
                            "fixture HTTPS response compression is forbidden"
                        )
                    peer_spki = _response_tls_spki_sha256(response)
                    chunks = []
                    total = 0
                    for chunk in response.iter_raw():
                        total += len(chunk)
                        if total > NANO3_FIXTURE_MUTATION_MAX_RESPONSE_BYTES:
                            raise Nano3FixtureMutationProtocolError(
                                "fixture HTTPS response exceeds its fixed byte bound"
                            )
                        chunks.append(chunk)
                    response_bytes = b"".join(chunks)
                    if not response_bytes:
                        raise Nano3FixtureMutationProtocolError(
                            "fixture HTTPS response body is empty"
                        )
                    encoded_signature = response.headers.get(
                        NANO3_FIXTURE_MUTATION_RESPONSE_SIGNATURE_HEADER
                    )
                    if encoded_signature is None:
                        raise Nano3FixtureMutationProtocolError(
                            "fixture HTTPS response signature header is absent"
                        )
                    try:
                        response_signature = base64.b64decode(
                            encoded_signature, validate=True
                        )
                    except (ValueError, TypeError) as exc:
                        raise Nano3FixtureMutationProtocolError(
                            "fixture HTTPS response signature header is invalid base64"
                        ) from exc
                    _validate_signature(
                        response_signature, "fixture HTTPS response signature"
                    )
        except Nano3FixtureMutationProtocolError:
            raise
        except httpx.HTTPError as exc:
            raise Nano3FixtureMutationProtocolError(
                f"fixture HTTPS request failed closed: {exc}"
            ) from exc
        return Nano3FixtureMutationWireResponse(
            record_bytes=response_bytes,
            signature=response_signature,
            peer_tls_spki_sha256=peer_spki,
        )

    return transport


def nano3_fixture_mutation_profile_sha256(
    profile: Nano3FixtureMutationEndpointProfile,
) -> str:
    if type(profile) is not Nano3FixtureMutationEndpointProfile:
        raise Nano3FixtureMutationProtocolError("exact fixture endpoint profile is required")
    endpoint_url = _validate_endpoint_url(profile.endpoint_url)
    fixture_key = _validate_public_key(profile.fixture_public_key, "fixture public key")
    requester_key = _validate_public_key(
        profile.requester_public_key, "requester public key"
    )
    return hashlib.sha256(
        _canonical(
            {
                "schema": "dcent.nano3.fixture-mutation-endpoint-profile.v1",
                "endpoint_url": endpoint_url,
                "fixture_asset_id": _token(
                    profile.fixture_asset_id, "fixture asset ID"
                ),
                "fixture_key_id": _key_id(
                    profile.fixture_key_id, fixture_key, "fixture key ID"
                ),
                "fixture_public_key_sha256": hashlib.sha256(fixture_key).hexdigest(),
                "tls_server_spki_sha256": _sha256(
                    profile.tls_server_spki_sha256, "TLS server SPKI SHA-256"
                ),
                "controller_firmware_sha256": _sha256(
                    profile.controller_firmware_sha256,
                    "controller firmware SHA-256",
                ),
                "requester_key_id": _key_id(
                    profile.requester_key_id, requester_key, "requester key ID"
                ),
                "requester_public_key_sha256": hashlib.sha256(
                    requester_key
                ).hexdigest(),
            },
            "fixture mutation endpoint profile",
        )
    ).hexdigest()


def canonical_nano3_fixture_mutation_request_bytes(
    value: Mapping[str, object],
) -> bytes:
    return _canonical(value, "fixture mutation request")


def canonical_nano3_fixture_mutation_response_bytes(
    value: Mapping[str, object],
) -> bytes:
    return _canonical(value, "fixture mutation response")


def build_nano3_fixture_mutation_request(
    *,
    profile: Nano3FixtureMutationEndpointProfile,
    request_id: str,
    session_id: str,
    host_challenge: str,
    permit_operation_nonce: str,
    global_consumption_receipt_sha256: str,
    fixture_erase_boundary_sha256: str,
    expected_fixture_counter: int,
    artifacts: Tuple[Nano3FixtureMutationArtifact, ...],
    write_steps: Tuple[Nano3FixtureMutationWriteStep, ...],
    issued_at_utc: int,
    expires_at_utc: int,
) -> bytes:
    """Build canonical detached-signature input for the fixture client."""

    if type(artifacts) is not tuple or any(
        type(item) is not Nano3FixtureMutationArtifact for item in artifacts
    ):
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation artifacts must be an exact typed tuple"
        )
    if type(write_steps) is not tuple or any(
        type(item) is not Nano3FixtureMutationWriteStep for item in write_steps
    ):
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation write steps must be an exact typed tuple"
        )
    mapping: Dict[str, object] = {
        "schema": NANO3_FIXTURE_MUTATION_REQUEST_SCHEMA,
        "mode": NANO3_FIXTURE_MUTATION_MODE,
        "content_source": NANO3_FIXTURE_MUTATION_CONTENT_SOURCE,
        "request_id": request_id,
        "profile_sha256": nano3_fixture_mutation_profile_sha256(profile),
        "fixture": {
            "asset_id": profile.fixture_asset_id,
            "fixture_key_id": profile.fixture_key_id,
            "controller_firmware_sha256": profile.controller_firmware_sha256,
        },
        "session": {
            "session_id": session_id,
            "host_challenge": host_challenge,
        },
        "authorization": {
            "permit_operation_nonce": permit_operation_nonce,
            "global_consumption_receipt_sha256": (
                global_consumption_receipt_sha256
            ),
            "fixture_erase_boundary_sha256": fixture_erase_boundary_sha256,
            "expected_fixture_counter": expected_fixture_counter,
        },
        "artifacts": [
            {
                "role": item.role,
                "media_type": item.media_type,
                "size_bytes": item.size_bytes,
                "sha256": item.sha256,
            }
            for item in artifacts
        ],
        "write_plan": {
            "execution_profile": NANO3_FIXTURE_MUTATION_EXECUTION_PROFILE,
            "persistent_data": "preserve",
            "preserved_ranges": [
                {"name": name, "offset": offset, "size_bytes": size}
                for name, offset, size in NANO3_FIXTURE_MUTATION_PRESERVED_RANGES
            ],
            "steps": [
                {
                    "slot": item.slot,
                    "offset": item.offset,
                    "size_bytes": item.size_bytes,
                    "candidate_offset": item.candidate_offset,
                    "payload_sha256": item.payload_sha256,
                }
                for item in write_steps
            ],
        },
        "validity": {
            "issued_at_utc": issued_at_utc,
            "expires_at_utc": expires_at_utc,
        },
        "requester": {
            "algorithm": "ed25519",
            "requester_key_id": profile.requester_key_id,
            "detached": True,
        },
    }
    record_bytes = canonical_nano3_fixture_mutation_request_bytes(mapping)
    parse_nano3_fixture_mutation_request(record_bytes)
    return record_bytes


def _parse_artifacts(value: object) -> Tuple[Nano3FixtureMutationArtifact, ...]:
    raw_items = _tuple(value, "request.artifacts")
    if len(raw_items) != len(NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES):
        raise Nano3FixtureMutationProtocolError(
            "request.artifacts must contain the complete fixed role set"
        )
    parsed = []
    for index, (raw, expected_role) in enumerate(
        zip(raw_items, NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES)
    ):
        item = _mapping(raw, f"request.artifacts[{index}]")
        _keys(item, {"media_type", "role", "sha256", "size_bytes"}, f"request.artifacts[{index}]")
        role = _token(item["role"], f"request.artifacts[{index}].role")
        if role != expected_role:
            raise Nano3FixtureMutationProtocolError(
                "request artifacts must use the exact role order"
            )
        media_type = item["media_type"]
        if media_type != NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES[role]:
            raise Nano3FixtureMutationProtocolError(
                f"request artifact {role} has the wrong media type"
            )
        size = _integer(
            item["size_bytes"], f"request.artifacts[{index}].size_bytes", minimum=1
        )
        if size > NANO3_FIXTURE_MUTATION_ARTIFACT_MAX_BYTES[role]:
            raise Nano3FixtureMutationProtocolError(
                f"request artifact {role} exceeds its fixed size bound"
            )
        if role == "fixture-erase-boundary-signature" and size != 64:
            raise Nano3FixtureMutationProtocolError(
                "fixture erase-boundary signature artifact must be 64 bytes"
            )
        if role == "fixture-erase-boundary-observer-public-key" and size != 32:
            raise Nano3FixtureMutationProtocolError(
                "fixture erase-boundary observer key artifact must be 32 bytes"
            )
        parsed.append(
            Nano3FixtureMutationArtifact(
                role=role,
                media_type=str(media_type),
                size_bytes=size,
                sha256=_sha256(
                    item["sha256"], f"request.artifacts[{index}].sha256"
                ),
            )
        )
    if len({item.sha256 for item in parsed}) != len(parsed):
        raise Nano3FixtureMutationProtocolError(
            "request artifacts must have distinct content digests"
        )
    return tuple(parsed)


def _parse_write_plan(value: object) -> Tuple[Nano3FixtureMutationWriteStep, ...]:
    plan = _mapping(value, "request.write_plan")
    _keys(
        plan,
        {"execution_profile", "persistent_data", "preserved_ranges", "steps"},
        "request.write_plan",
    )
    if plan["execution_profile"] != NANO3_FIXTURE_MUTATION_EXECUTION_PROFILE:
        raise Nano3FixtureMutationProtocolError(
            "request write plan has the wrong execution profile"
        )
    if plan["persistent_data"] != "preserve":
        raise Nano3FixtureMutationProtocolError(
            "request write plan must preserve persistent data"
        )
    raw_preserved = _tuple(
        plan["preserved_ranges"], "request.write_plan.preserved_ranges"
    )
    preserved = []
    for index, raw in enumerate(raw_preserved):
        item = _mapping(raw, f"request.write_plan.preserved_ranges[{index}]")
        _keys(
            item,
            {"name", "offset", "size_bytes"},
            f"request.write_plan.preserved_ranges[{index}]",
        )
        preserved.append(
            (
                item["name"],
                _integer(
                    item["offset"],
                    f"request.write_plan.preserved_ranges[{index}].offset",
                ),
                _integer(
                    item["size_bytes"],
                    f"request.write_plan.preserved_ranges[{index}].size_bytes",
                    minimum=1,
                ),
            )
        )
    if tuple(preserved) != NANO3_FIXTURE_MUTATION_PRESERVED_RANGES:
        raise Nano3FixtureMutationProtocolError(
            "request write plan has the wrong preserved-range set/order"
        )
    raw_steps = _tuple(plan["steps"], "request.write_plan.steps")
    expected = (
        ("rootfs_2", 0x02C00000, 0x01800000, 0x00000000),
        ("rootfs_1", 0x01400000, 0x01800000, 0x01800000),
    )
    if len(raw_steps) != len(expected):
        raise Nano3FixtureMutationProtocolError(
            "request write plan requires exactly recovery B then active A"
        )
    result = []
    for index, (raw, expected_step) in enumerate(zip(raw_steps, expected)):
        step = _mapping(raw, f"request.write_plan.steps[{index}]")
        _keys(
            step,
            {"candidate_offset", "offset", "payload_sha256", "size_bytes", "slot"},
            f"request.write_plan.steps[{index}]",
        )
        slot = step["slot"]
        offset = _integer(step["offset"], f"request.write_plan.steps[{index}].offset")
        size = _integer(
            step["size_bytes"],
            f"request.write_plan.steps[{index}].size_bytes",
            minimum=1,
        )
        candidate_offset = _integer(
            step["candidate_offset"],
            f"request.write_plan.steps[{index}].candidate_offset",
        )
        if (slot, offset, size, candidate_offset) != expected_step:
            raise Nano3FixtureMutationProtocolError(
                "request write plan must be exact recovery B then active A spans"
            )
        result.append(
            Nano3FixtureMutationWriteStep(
                slot=str(slot),
                offset=offset,
                size_bytes=size,
                candidate_offset=candidate_offset,
                payload_sha256=_sha256(
                    step["payload_sha256"],
                    f"request.write_plan.steps[{index}].payload_sha256",
                ),
            )
        )
    return tuple(result)


def parse_nano3_fixture_mutation_request(
    record_bytes: bytes,
) -> Nano3FixtureMutationRequest:
    root = _load_canonical(
        record_bytes,
        NANO3_FIXTURE_MUTATION_MAX_REQUEST_BYTES,
        "fixture mutation request",
    )
    _keys(
        root,
        {
            "artifacts",
            "authorization",
            "content_source",
            "fixture",
            "mode",
            "profile_sha256",
            "request_id",
            "requester",
            "schema",
            "session",
            "validity",
            "write_plan",
        },
        "fixture mutation request",
    )
    if root["schema"] != NANO3_FIXTURE_MUTATION_REQUEST_SCHEMA:
        raise Nano3FixtureMutationProtocolError("fixture mutation request schema mismatch")
    if root["mode"] != NANO3_FIXTURE_MUTATION_MODE:
        raise Nano3FixtureMutationProtocolError("fixture mutation request mode mismatch")
    if root["content_source"] != NANO3_FIXTURE_MUTATION_CONTENT_SOURCE:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation request requires the fixture-owned content store"
        )

    fixture = _mapping(root["fixture"], "request.fixture")
    _keys(
        fixture,
        {"asset_id", "controller_firmware_sha256", "fixture_key_id"},
        "request.fixture",
    )
    session = _mapping(root["session"], "request.session")
    _keys(session, {"host_challenge", "session_id"}, "request.session")
    authorization = _mapping(root["authorization"], "request.authorization")
    _keys(
        authorization,
        {
            "expected_fixture_counter",
            "fixture_erase_boundary_sha256",
            "global_consumption_receipt_sha256",
            "permit_operation_nonce",
        },
        "request.authorization",
    )
    validity = _mapping(root["validity"], "request.validity")
    _keys(validity, {"expires_at_utc", "issued_at_utc"}, "request.validity")
    requester = _mapping(root["requester"], "request.requester")
    _keys(
        requester,
        {"algorithm", "detached", "requester_key_id"},
        "request.requester",
    )
    if requester["algorithm"] != "ed25519" or requester["detached"] is not True:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation requester must use detached Ed25519"
        )

    issued = _integer(validity["issued_at_utc"], "request.validity.issued_at_utc")
    expires = _integer(validity["expires_at_utc"], "request.validity.expires_at_utc")
    if expires <= issued or expires - issued > NANO3_FIXTURE_MUTATION_MAX_TTL_S:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation request validity must be positive and at most 30 seconds"
        )

    expected_counter = _integer(
        authorization["expected_fixture_counter"],
        "request.authorization.expected_fixture_counter",
    )
    if expected_counter == _MAX_INTEGER:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation request counter cannot advance"
        )
    return Nano3FixtureMutationRequest(
        request_id=_uuid(root["request_id"], "request.request_id"),
        profile_sha256=_sha256(root["profile_sha256"], "request.profile_sha256"),
        fixture_asset_id=_token(fixture["asset_id"], "request.fixture.asset_id"),
        fixture_key_id=_token(
            fixture["fixture_key_id"], "request.fixture.fixture_key_id"
        ),
        controller_firmware_sha256=_sha256(
            fixture["controller_firmware_sha256"],
            "request.fixture.controller_firmware_sha256",
        ),
        session_id=_uuid(session["session_id"], "request.session.session_id"),
        host_challenge=_sha256(
            session["host_challenge"], "request.session.host_challenge"
        ),
        permit_operation_nonce=_sha256(
            authorization["permit_operation_nonce"],
            "request.authorization.permit_operation_nonce",
        ),
        global_consumption_receipt_sha256=_sha256(
            authorization["global_consumption_receipt_sha256"],
            "request.authorization.global_consumption_receipt_sha256",
        ),
        fixture_erase_boundary_sha256=_sha256(
            authorization["fixture_erase_boundary_sha256"],
            "request.authorization.fixture_erase_boundary_sha256",
        ),
        expected_fixture_counter=expected_counter,
        artifacts=_parse_artifacts(root["artifacts"]),
        write_steps=_parse_write_plan(root["write_plan"]),
        issued_at_utc=issued,
        expires_at_utc=expires,
        requester_key_id=_token(
            requester["requester_key_id"], "request.requester.requester_key_id"
        ),
    )


def verify_nano3_fixture_mutation_request(
    *,
    record_bytes: bytes,
    signature: bytes,
    profile: Nano3FixtureMutationEndpointProfile,
    verification_time_utc: int,
) -> Nano3FixtureMutationRequest:
    request = parse_nano3_fixture_mutation_request(record_bytes)
    profile_sha256 = nano3_fixture_mutation_profile_sha256(profile)
    if request.profile_sha256 != profile_sha256:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation request does not bind the exact endpoint profile"
        )
    if (
        request.fixture_asset_id != profile.fixture_asset_id
        or request.fixture_key_id != profile.fixture_key_id
        or request.controller_firmware_sha256 != profile.controller_firmware_sha256
        or request.requester_key_id != profile.requester_key_id
    ):
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation request identity differs from the pinned endpoint profile"
        )
    artifacts = {item.role: item for item in request.artifacts}
    if (
        artifacts["fixture-erase-boundary-record"].sha256
        != request.fixture_erase_boundary_sha256
    ):
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation request boundary digest differs from its staged artifact"
        )
    now = _integer(verification_time_utc, "request verification time")
    if now < request.issued_at_utc - NANO3_FIXTURE_MUTATION_MAX_FUTURE_SKEW_S:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation request was issued too far in the future"
        )
    if now >= request.expires_at_utc:
        raise Nano3FixtureMutationProtocolError("fixture mutation request is expired")
    key = _validate_public_key(profile.requester_public_key, "requester public key")
    sig = _validate_signature(signature, "request signature")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(sig, record_bytes)
    except InvalidSignature as exc:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation requester signature is invalid"
        ) from exc
    return request


def _parse_stages(value: object) -> Tuple[str, ...]:
    raw = _tuple(value, "response.stages")
    stages = tuple(_token(item, "response.stages[]") for item in raw)
    if len(set(stages)) != len(stages):
        raise Nano3FixtureMutationProtocolError("response stages contain duplicates")
    if stages != NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[: len(stages)]:
        raise Nano3FixtureMutationProtocolError(
            "response stages are not an exact prefix of the fixed executor order"
        )
    return stages


def _parse_readbacks(value: object) -> Tuple[Tuple[str, str], ...]:
    raw = _tuple(value, "response.readback_sha256")
    result = []
    for index, item_value in enumerate(raw):
        item = _mapping(item_value, f"response.readback_sha256[{index}]")
        _keys(item, {"sha256", "slot"}, f"response.readback_sha256[{index}]")
        slot = item["slot"]
        if slot not in ("rootfs_2", "rootfs_1"):
            raise Nano3FixtureMutationProtocolError("response readback slot is invalid")
        result.append(
            (
                str(slot),
                _sha256(item["sha256"], f"response.readback_sha256[{index}].sha256"),
            )
        )
    if tuple(slot for slot, _digest in result) not in (
        (),
        ("rootfs_2",),
        ("rootfs_2", "rootfs_1"),
    ):
        raise Nano3FixtureMutationProtocolError(
            "response readbacks are not an exact recovery-first prefix"
        )
    return tuple(result)


def parse_nano3_fixture_mutation_response(
    record_bytes: bytes,
) -> Nano3FixtureMutationResponse:
    root = _load_canonical(
        record_bytes,
        NANO3_FIXTURE_MUTATION_MAX_RESPONSE_BYTES,
        "fixture mutation response",
    )
    _keys(
        root,
        {
            "fixture",
            "issued_at_utc",
            "mode",
            "mutation_latch_crossed",
            "outcome",
            "profile_sha256",
            "readback_sha256",
            "request_id",
            "request_sha256",
            "response_id",
            "schema",
            "session",
            "signer",
            "stages",
        },
        "fixture mutation response",
    )
    if root["schema"] != NANO3_FIXTURE_MUTATION_RESPONSE_SCHEMA:
        raise Nano3FixtureMutationProtocolError("fixture mutation response schema mismatch")
    if root["mode"] != NANO3_FIXTURE_MUTATION_MODE:
        raise Nano3FixtureMutationProtocolError("fixture mutation response mode mismatch")
    fixture = _mapping(root["fixture"], "response.fixture")
    _keys(
        fixture,
        {
            "asset_id",
            "controller_firmware_sha256",
            "fixture_counter",
            "fixture_key_id",
            "previous_fixture_counter",
        },
        "response.fixture",
    )
    session = _mapping(root["session"], "response.session")
    _keys(session, {"host_challenge", "session_id"}, "response.session")
    signer = _mapping(root["signer"], "response.signer")
    _keys(signer, {"algorithm", "detached", "fixture_key_id"}, "response.signer")
    if signer["algorithm"] != "ed25519" or signer["detached"] is not True:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation response must use detached Ed25519"
        )
    fixture_key_id = _token(
        fixture["fixture_key_id"], "response.fixture.fixture_key_id"
    )
    if signer["fixture_key_id"] != fixture_key_id:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation response signer does not match fixture key ID"
        )
    outcome = root["outcome"]
    if outcome not in NANO3_FIXTURE_MUTATION_OUTCOMES:
        raise Nano3FixtureMutationProtocolError("fixture mutation response outcome is invalid")
    previous_counter = _integer(
        fixture["previous_fixture_counter"],
        "response.fixture.previous_fixture_counter",
    )
    counter = _integer(
        fixture["fixture_counter"], "response.fixture.fixture_counter", minimum=1
    )
    if counter != previous_counter + 1:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation response counter is not exactly adjacent"
        )
    latch = _boolean(root["mutation_latch_crossed"], "response.mutation_latch_crossed")
    stages = _parse_stages(root["stages"])
    readbacks = _parse_readbacks(root["readback_sha256"])
    if outcome == "completed":
        if not latch or stages != NANO3_FIXTURE_MUTATION_COMPLETED_STAGES:
            raise Nano3FixtureMutationProtocolError(
                "completed response requires the exact full executor and crossed latch"
            )
        if tuple(slot for slot, _digest in readbacks) != ("rootfs_2", "rootfs_1"):
            raise Nano3FixtureMutationProtocolError(
                "completed response requires both recovery-first readbacks"
            )
    elif outcome == "uncertain-after-mutation-latch":
        if not latch or "mutation-latch-crossed" not in stages:
            raise Nano3FixtureMutationProtocolError(
                "uncertain response requires a crossed mutation latch"
            )
    elif latch or "mutation-latch-crossed" in stages:
        raise Nano3FixtureMutationProtocolError(
            "pre-mutation refusal cannot claim a crossed mutation latch"
        )
    if outcome in ("refused-before-usb", "refused-before-mutation") and readbacks:
        raise Nano3FixtureMutationProtocolError(
            "pre-mutation refusal cannot report NAND readback completion"
        )
    if outcome == "refused-before-usb" and "usb-owned-by-fixture" in stages:
        raise Nano3FixtureMutationProtocolError(
            "before-USB refusal cannot claim fixture USB contact"
        )
    for slot, _digest in readbacks:
        stage = f"{slot.replace('_', '-')}-readback-verified"
        if stage not in stages:
            raise Nano3FixtureMutationProtocolError(
                "fixture response readback lacks its ordered completion stage"
            )

    return Nano3FixtureMutationResponse(
        response_id=_uuid(root["response_id"], "response.response_id"),
        request_id=_uuid(root["request_id"], "response.request_id"),
        request_sha256=_sha256(root["request_sha256"], "response.request_sha256"),
        profile_sha256=_sha256(root["profile_sha256"], "response.profile_sha256"),
        fixture_asset_id=_token(fixture["asset_id"], "response.fixture.asset_id"),
        fixture_key_id=fixture_key_id,
        controller_firmware_sha256=_sha256(
            fixture["controller_firmware_sha256"],
            "response.fixture.controller_firmware_sha256",
        ),
        session_id=_uuid(session["session_id"], "response.session.session_id"),
        host_challenge=_sha256(
            session["host_challenge"], "response.session.host_challenge"
        ),
        previous_fixture_counter=previous_counter,
        fixture_counter=counter,
        outcome=str(outcome),
        mutation_latch_crossed=latch,
        stages=stages,
        readback_sha256=readbacks,
        issued_at_utc=_integer(root["issued_at_utc"], "response.issued_at_utc"),
    )


def verify_nano3_fixture_mutation_response(
    *,
    record_bytes: bytes,
    signature: bytes,
    request: Nano3FixtureMutationRequest,
    request_sha256: str,
    profile: Nano3FixtureMutationEndpointProfile,
    verification_time_utc: int,
) -> Nano3FixtureMutationResponse:
    if type(request) is not Nano3FixtureMutationRequest:
        raise Nano3FixtureMutationProtocolError("exact parsed mutation request is required")
    response = parse_nano3_fixture_mutation_response(record_bytes)
    expected_profile_sha256 = nano3_fixture_mutation_profile_sha256(profile)
    if (
        response.request_id != request.request_id
        or response.request_sha256 != request_sha256
        or response.profile_sha256 != expected_profile_sha256
        or response.fixture_asset_id != profile.fixture_asset_id
        or response.fixture_key_id != profile.fixture_key_id
        or response.controller_firmware_sha256 != profile.controller_firmware_sha256
        or response.session_id != request.session_id
        or response.host_challenge != request.host_challenge
        or response.previous_fixture_counter != request.expected_fixture_counter
    ):
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation response does not exactly bind the submitted request/profile"
        )
    now = _integer(verification_time_utc, "response verification time")
    if response.issued_at_utc < request.issued_at_utc:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation response predates its request"
        )
    if response.issued_at_utc > now + NANO3_FIXTURE_MUTATION_MAX_FUTURE_SKEW_S:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation response is too far in the future"
        )
    expected_readbacks = {
        step.slot: step.payload_sha256 for step in request.write_steps
    }
    if any(
        expected_readbacks.get(slot) != digest
        for slot, digest in response.readback_sha256
    ):
        raise Nano3FixtureMutationProtocolError(
            "fixture response readback differs from the signed write plan"
        )
    if response.outcome == "completed":
        if response.readback_sha256 != tuple(expected_readbacks.items()):
            raise Nano3FixtureMutationProtocolError(
                "completed fixture response readbacks differ from the signed write plan"
            )
    key = _validate_public_key(profile.fixture_public_key, "fixture public key")
    sig = _validate_signature(signature, "fixture response signature")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(sig, record_bytes)
    except InvalidSignature as exc:
        raise Nano3FixtureMutationProtocolError(
            "fixture mutation response signature is invalid"
        ) from exc
    return response


def submit_nano3_fixture_mutation(
    *,
    record_bytes: bytes,
    signature: bytes,
    profile: Nano3FixtureMutationEndpointProfile,
    verification_time_utc: int,
    transport: Nano3FixtureMutationTransport,
) -> Nano3FixtureMutationSubmission:
    """Submit to a fixture-owned USB proxy; never return a host USB handle."""

    if not callable(transport):
        raise Nano3FixtureMutationProtocolError("fixture mutation transport is required")
    request = verify_nano3_fixture_mutation_request(
        record_bytes=record_bytes,
        signature=signature,
        profile=profile,
        verification_time_utc=verification_time_utc,
    )
    request_sha256 = hashlib.sha256(record_bytes).hexdigest()
    wire = transport(
        profile.endpoint_url,
        record_bytes,
        signature,
        NANO3_FIXTURE_MUTATION_TRANSPORT_TIMEOUT_S,
    )
    if type(wire) is not Nano3FixtureMutationWireResponse:
        raise Nano3FixtureMutationProtocolError(
            "fixture transport must return the exact immutable wire response"
        )
    peer_spki = _sha256(
        wire.peer_tls_spki_sha256, "fixture peer TLS SPKI SHA-256"
    )
    if peer_spki != profile.tls_server_spki_sha256:
        raise Nano3FixtureMutationProtocolError(
            "fixture TLS peer SPKI differs from the pinned endpoint profile"
        )
    response = verify_nano3_fixture_mutation_response(
        record_bytes=wire.record_bytes,
        signature=wire.signature,
        request=request,
        request_sha256=request_sha256,
        profile=profile,
        verification_time_utc=verification_time_utc,
    )
    return Nano3FixtureMutationSubmission(
        request=request,
        response=response,
        request_sha256=request_sha256,
        response_sha256=hashlib.sha256(wire.record_bytes).hexdigest(),
        fixture_public_key_sha256=hashlib.sha256(profile.fixture_public_key).hexdigest(),
        tls_server_spki_sha256=peer_spki,
    )


__all__ = [
    "NANO3_FIXTURE_MUTATION_REQUEST_SCHEMA",
    "NANO3_FIXTURE_MUTATION_RESPONSE_SCHEMA",
    "NANO3_FIXTURE_MUTATION_MODE",
    "NANO3_FIXTURE_MUTATION_CONTENT_SOURCE",
    "NANO3_FIXTURE_MUTATION_ENDPOINT_PATH",
    "NANO3_FIXTURE_MUTATION_EXECUTION_PROFILE",
    "NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES",
    "NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES",
    "NANO3_FIXTURE_MUTATION_PRESERVED_RANGES",
    "NANO3_FIXTURE_MUTATION_OUTCOMES",
    "NANO3_FIXTURE_MUTATION_COMPLETED_STAGES",
    "NANO3_FIXTURE_MUTATION_REQUEST_MEDIA_TYPE",
    "NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE",
    "Nano3FixtureMutationProtocolError",
    "Nano3FixtureMutationEndpointProfile",
    "Nano3FixtureMutationArtifact",
    "Nano3FixtureMutationWriteStep",
    "Nano3FixtureMutationRequest",
    "Nano3FixtureMutationResponse",
    "Nano3FixtureMutationSubmission",
    "Nano3FixtureMutationWireResponse",
    "Nano3FixtureMutationTransport",
    "nano3_fixture_mutation_tls_spki_sha256",
    "build_nano3_fixture_mutation_https_transport",
    "nano3_fixture_mutation_profile_sha256",
    "canonical_nano3_fixture_mutation_request_bytes",
    "canonical_nano3_fixture_mutation_response_bytes",
    "build_nano3_fixture_mutation_request",
    "parse_nano3_fixture_mutation_request",
    "verify_nano3_fixture_mutation_request",
    "parse_nano3_fixture_mutation_response",
    "verify_nano3_fixture_mutation_response",
    "submit_nano3_fixture_mutation",
]
