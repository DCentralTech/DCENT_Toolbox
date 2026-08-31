# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verification of a fixture's first-USB Nano 3 observation.

The v1 record is a short-lived, detached-Ed25519-signed statement made after
the reviewed loader has started and the bounded read-only K230 fingerprint has
completed.  It is evidence about what the supplied fixture key claimed to
observe.  It is deliberately not a contact, erase, mutation, identity, time,
or counter-persistence capability.

Artifact hashes, manufacturer evidence, USB topology, and predecessor counters
are fixture-signed claims only.  This module does not reopen raw artifacts,
re-observe labels, prove durable counter state, or establish physical identity.

The verifier performs no USB, filesystem, network, key-discovery, persistence,
or private-key operation.  A normal return means only that the exact canonical
bytes, signature, independently supplied expectations, fingerprint projection,
and bounded chronology are internally consistent.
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
from dcent_toolbox.core.nano3_fixture_identity import (
    Nano3FirstUsbFixtureIdentity,
    Nano3FirstUsbTargetIdentity,
)
from dcent_toolbox.transport.k230_kburn import K230_PID, K230_VID, MEDIUM_SPI_NAND


NANO3_FIXTURE_FIRST_USB_OBSERVATION_SCHEMA = "dcent.nano3.fixture-first-usb-observation.v1"
NANO3_FIXTURE_FIRST_USB_SIGNER_ROLE = "fixture-first-usb-observer"
NANO3_FIXTURE_FIRST_USB_SIGNER_PURPOSE = "read-only-post-loader-observation"
NANO3_FIXTURE_FIRST_USB_IDENTITY_ORIGIN = "fixture-observed"
NANO3_FIXTURE_FIRST_USB_IDENTITY_ASSURANCE = "fixture-label-correlation-only"
NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_METHOD = "fixture-label-correlation-sha256-v1"
NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_PREIMAGE_SCOPE = (
    "signed-fixture-and-target-label-bindings-v1"
)
NANO3_FIXTURE_FIRST_USB_LABEL_CORRELATION_SCHEMA = "dcent.nano3.fixture-label-correlation.v1"
NANO3_FIXTURE_FIRST_USB_MANUFACTURER_EVIDENCE_METHOD = (
    "fixture-observed-manufacturer-evidence-sha256-v1"
)

NANO3_FIXTURE_FIRST_USB_SIGNATURE_BYTES = 64
NANO3_FIXTURE_FIRST_USB_PUBLIC_KEY_BYTES = 32
MAX_NANO3_FIXTURE_FIRST_USB_RECORD_BYTES = 64 * 1024
MAX_NANO3_FIXTURE_FIRST_USB_TTL_S = 30
MAX_NANO3_FIXTURE_FIRST_USB_LIVE_AGE_S = 30
MAX_NANO3_FIXTURE_FIRST_USB_FUTURE_SKEW_S = 5
MAX_COUNTER_VALUE = 0x7FFF_FFFF_FFFF_FFFF
MAX_USB_PORT_DEPTH = 32
MAX_NANO3_FIXTURE_FIRST_USB_JSON_DEPTH = 16

_ED25519_FIELD = (1 << 255) - 19
_ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_FIELD - 2, _ED25519_FIELD)) % _ED25519_FIELD
_ED25519_SQRT_M1 = pow(2, (_ED25519_FIELD - 1) // 4, _ED25519_FIELD)
_PLACEHOLDER_MARKERS = (
    "awaiting",
    "candidate",
    "dummy",
    "example",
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


class Nano3FixtureFirstUsbError(RuntimeError):
    """A first-USB observation failed closed without device contact."""


@dataclass(frozen=True)
class Nano3FirstUsbSession:
    session_id: str
    host_challenge: str


@dataclass(frozen=True)
class Nano3FirstUsbTopology:
    vid: int
    pid: int
    bus: int
    port_numbers: Tuple[int, ...]
    loader_sha256: str


@dataclass(frozen=True)
class Nano3FirstUsbReleaseBindings:
    manifest_sha256: str
    image_sha256: str
    rollback_sha256: str
    recovery_set_binding_sha256: str
    permit_sha256: str
    operation_nonce: str
    contact_readiness_sha256: str


@dataclass(frozen=True)
class Nano3FirstUsbFingerprintWindow:
    name: str
    offset: int
    size: int
    sha256: str


@dataclass(frozen=True)
class Nano3FirstUsbFingerprintProjection:
    schema: str
    model: str
    profile_revision: str
    verdict: str
    accepted_revision: str
    fingerprint_sha256: str
    capacity: int
    block_size: int
    erase_size: int
    media_type: int
    bytes_read: int
    windows: Tuple[Nano3FirstUsbFingerprintWindow, ...]


@dataclass(frozen=True)
class Nano3FirstUsbCounter:
    counter_domain: str
    predecessor_counter: int
    observation_counter: int


@dataclass(frozen=True)
class Nano3FirstUsbTiming:
    issued_at_utc: int
    observed_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3FirstUsbSigner:
    algorithm: str
    fixture_key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3FixtureFirstUsbObservation:
    schema: str
    observation_id: str
    session: Nano3FirstUsbSession
    fixture: Nano3FirstUsbFixtureIdentity
    target: Nano3FirstUsbTargetIdentity
    usb: Nano3FirstUsbTopology
    bindings: Nano3FirstUsbReleaseBindings
    fingerprint: Nano3FirstUsbFingerprintProjection
    counter: Nano3FirstUsbCounter
    timing: Nano3FirstUsbTiming
    signer: Nano3FirstUsbSigner


@dataclass(frozen=True)
class Nano3FixtureFirstUsbExpectedBindings:
    """Complete facts independently expected for one exact observation."""

    observation_id: str
    session: Nano3FirstUsbSession
    fixture: Nano3FirstUsbFixtureIdentity
    target: Nano3FirstUsbTargetIdentity
    usb: Nano3FirstUsbTopology
    bindings: Nano3FirstUsbReleaseBindings
    fingerprint: Nano3FirstUsbFingerprintProjection
    counter: Nano3FirstUsbCounter
    timing: Nano3FirstUsbTiming


@dataclass(frozen=True)
class Nano3FixtureFirstUsbObservationFacts:
    """Non-authorizing facts returned after successful pure verification."""

    observation: Nano3FixtureFirstUsbObservation
    observation_sha256: str
    fixture_public_key_sha256: str
    verification_time_utc: int
    measurement_origin: str = field(default="fixture-signed-observation", init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    durable_predecessor_verified: bool = field(default=False, init=False)
    cryptographic_unit_identity_proven: bool = field(default=False, init=False)
    physical_identity_proven: bool = field(default=False, init=False)
    physical_usb_topology_proven: bool = field(default=False, init=False)
    manufacturer_evidence_reverified: bool = field(default=False, init=False)
    raw_bound_artifacts_reverified: bool = field(default=False, init=False)
    fixture_label_correlation_physically_proven: bool = field(default=False, init=False)
    device_contact_proven: bool = field(default=False, init=False)
    erase_proven: bool = field(default=False, init=False)
    persistent_media_mutation_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


def _canonical_bytes(record: Mapping[str, object], context: str, *, newline: bool) -> bytes:
    try:
        encoded = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise Nano3FixtureFirstUsbError(
            f"{context} cannot be serialized canonically: {exc}"
        ) from exc
    return (encoded + ("\n" if newline else "")).encode("ascii")


def canonical_nano3_fixture_first_usb_observation_bytes(
    record: Mapping[str, object],
) -> bytes:
    """Serialize one observation as canonical newline-terminated ASCII JSON."""

    return _canonical_bytes(record, "first-USB observation", newline=True)


def _reject_duplicate_json_keys(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureFirstUsbError(f"first-USB observation repeats JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer_number(value: str) -> object:
    raise Nano3FixtureFirstUsbError(f"first-USB observation contains non-integer number {value!r}")


def _require_object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3FixtureFirstUsbError(f"{context} must be an object")
    return value


def _require_exact_keys(value: Mapping[str, object], expected: Sequence[str], context: str) -> None:
    expected_set = set(expected)
    actual = set(value)
    if actual != expected_set:
        raise Nano3FixtureFirstUsbError(
            f"{context} keys mismatch: missing={sorted(expected_set - actual)}, "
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
    allow_placeholder: bool = False,
) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum_length
        or value != value.strip()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or (not allow_placeholder and _contains_placeholder(value))
    ):
        raise Nano3FixtureFirstUsbError(
            f"{context} must be bounded printable non-placeholder ASCII without whitespace"
        )
    return value


def _require_integer(value: object, context: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise Nano3FixtureFirstUsbError(f"{context} must be an integer in {minimum}..{maximum}")
    return value


def _require_boolean(value: object, context: str) -> bool:
    if type(value) is not bool:
        raise Nano3FixtureFirstUsbError(f"{context} must be a boolean")
    return value


def _require_bounded_json_depth(root: object) -> None:
    pending = [(root, 1)]
    while pending:
        value, depth = pending.pop()
        if depth > MAX_NANO3_FIXTURE_FIRST_USB_JSON_DEPTH:
            raise Nano3FixtureFirstUsbError(
                "first-USB observation nesting exceeds the admitted depth"
            )
        if isinstance(value, dict):
            pending.extend((item, depth + 1) for item in value.values())
        elif isinstance(value, list):
            pending.extend((item, depth + 1) for item in value)


def _require_sha256(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureFirstUsbError(f"{context} must be nonzero lowercase SHA-256")
    return value


def _require_key_id(value: object, context: str) -> str:
    key_id = _require_text(value, context, maximum_length=79)
    prefix = "ed25519-sha256:"
    if not key_id.startswith(prefix):
        raise Nano3FixtureFirstUsbError(f"{context} must be an Ed25519 SHA-256 key ID")
    _require_sha256(key_id[len(prefix) :], context)
    return key_id


def _require_uuid(value: object, context: str) -> str:
    text = _require_text(value, context, maximum_length=36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3FixtureFirstUsbError(f"{context} must be a canonical UUID") from exc
    if parsed.int == 0 or str(parsed) != text:
        raise Nano3FixtureFirstUsbError(f"{context} must be a nonzero lowercase canonical UUID")
    return text


def _require_hex_256(value: object, context: str) -> str:
    return _require_sha256(value, context)


def _parse_session(value: object) -> Nano3FirstUsbSession:
    item = _require_object(value, "session")
    _require_exact_keys(item, ("session_id", "host_challenge"), "session")
    return Nano3FirstUsbSession(
        session_id=_require_uuid(item["session_id"], "session.session_id"),
        host_challenge=_require_hex_256(item["host_challenge"], "session.host_challenge"),
    )


def _parse_fixture(value: object) -> Nano3FirstUsbFixtureIdentity:
    item = _require_object(value, "fixture")
    _require_exact_keys(
        item,
        (
            "fixture_id",
            "fixture_hardware_revision",
            "fixture_firmware_sha256",
            "station_id",
            "station_firmware_sha256",
            "controller_id",
            "controller_firmware_sha256",
            "fixture_key_id",
        ),
        "fixture",
    )
    return Nano3FirstUsbFixtureIdentity(
        fixture_id=_require_text(item["fixture_id"], "fixture.fixture_id"),
        fixture_hardware_revision=_require_text(
            item["fixture_hardware_revision"], "fixture.fixture_hardware_revision"
        ),
        fixture_firmware_sha256=_require_sha256(
            item["fixture_firmware_sha256"], "fixture.fixture_firmware_sha256"
        ),
        station_id=_require_text(item["station_id"], "fixture.station_id"),
        station_firmware_sha256=_require_sha256(
            item["station_firmware_sha256"], "fixture.station_firmware_sha256"
        ),
        controller_id=_require_text(item["controller_id"], "fixture.controller_id"),
        controller_firmware_sha256=_require_sha256(
            item["controller_firmware_sha256"],
            "fixture.controller_firmware_sha256",
        ),
        fixture_key_id=_require_key_id(item["fixture_key_id"], "fixture.fixture_key_id"),
    )


def _parse_target(value: object) -> Nano3FirstUsbTargetIdentity:
    item = _require_object(value, "target")
    _require_exact_keys(
        item,
        (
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
        ),
        "target",
    )
    target = Nano3FirstUsbTargetIdentity(
        model=_require_text(item["model"], "target.model"),
        profile_revision=_require_text(item["profile_revision"], "target.profile_revision"),
        hardware_revision=_require_text(item["hardware_revision"], "target.hardware_revision"),
        operator_asset_id=_require_text(item["operator_asset_id"], "target.operator_asset_id"),
        manufacturer=_require_text(item["manufacturer"], "target.manufacturer"),
        manufacturer_evidence_method=_require_text(
            item["manufacturer_evidence_method"],
            "target.manufacturer_evidence_method",
        ),
        manufacturer_evidence_sha256=_require_sha256(
            item["manufacturer_evidence_sha256"],
            "target.manufacturer_evidence_sha256",
        ),
        identity_origin=_require_text(item["identity_origin"], "target.identity_origin"),
        identity_assurance=_require_text(item["identity_assurance"], "target.identity_assurance"),
        device_identity_method=_require_text(
            item["device_identity_method"], "target.device_identity_method"
        ),
        device_identity_preimage_scope=_require_text(
            item["device_identity_preimage_scope"],
            "target.device_identity_preimage_scope",
        ),
        device_identity_digest=_require_sha256(
            item["device_identity_digest"], "target.device_identity_digest"
        ),
    )
    if target.model != "nano3":
        raise Nano3FixtureFirstUsbError("target.model must be the non-S Nano 3 profile")
    if target.manufacturer.lower() != "canaan":
        raise Nano3FixtureFirstUsbError("target.manufacturer must identify Canaan")
    if (
        target.manufacturer_evidence_method != NANO3_FIXTURE_FIRST_USB_MANUFACTURER_EVIDENCE_METHOD
        or target.identity_origin != NANO3_FIXTURE_FIRST_USB_IDENTITY_ORIGIN
        or target.identity_assurance != NANO3_FIXTURE_FIRST_USB_IDENTITY_ASSURANCE
        or target.device_identity_method != NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_METHOD
        or target.device_identity_preimage_scope
        != NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_PREIMAGE_SCOPE
    ):
        raise Nano3FixtureFirstUsbError(
            "target identity method/origin/assurance contract is unsupported"
        )
    return target


def canonical_nano3_fixture_label_correlation_bytes(
    fixture: Nano3FirstUsbFixtureIdentity,
    target: Nano3FirstUsbTargetIdentity,
) -> bytes:
    """Encode the closed label-correlation preimage; this proves no identity."""

    if type(fixture) is not Nano3FirstUsbFixtureIdentity:
        raise Nano3FixtureFirstUsbError("label correlation fixture must be exact typed facts")
    if type(target) is not Nano3FirstUsbTargetIdentity:
        raise Nano3FixtureFirstUsbError("label correlation target must be exact typed facts")
    # Re-parse the complete typed values so malformed hand-constructed
    # dataclasses cannot create a weaker digest contract.  The digest field is
    # deliberately replaced while computing its own preimage.
    fixture = _parse_fixture(dict(fixture.__dict__))
    target_projection = dict(target.__dict__)
    target_projection["device_identity_digest"] = "1" * 64
    target = _parse_target(target_projection)
    preimage = {
        "schema": NANO3_FIXTURE_FIRST_USB_LABEL_CORRELATION_SCHEMA,
        "fixture": {
            "fixture_id": fixture.fixture_id,
            "station_id": fixture.station_id,
            "controller_id": fixture.controller_id,
        },
        "target": {
            "model": target.model,
            "profile_revision": target.profile_revision,
            "hardware_revision": target.hardware_revision,
            "operator_asset_id": target.operator_asset_id,
            "manufacturer": target.manufacturer,
            "manufacturer_evidence_method": target.manufacturer_evidence_method,
            "manufacturer_evidence_sha256": target.manufacturer_evidence_sha256,
        },
    }
    return _canonical_bytes(preimage, "fixture-label correlation", newline=False)


def compute_nano3_fixture_label_correlation_sha256(
    fixture: Nano3FirstUsbFixtureIdentity,
    target: Nano3FirstUsbTargetIdentity,
) -> str:
    """Hash exact signed labels without claiming physical or cryptographic identity."""

    return hashlib.sha256(
        canonical_nano3_fixture_label_correlation_bytes(fixture, target)
    ).hexdigest()


def _parse_usb(value: object) -> Nano3FirstUsbTopology:
    item = _require_object(value, "usb")
    _require_exact_keys(item, ("vid", "pid", "bus", "port_numbers", "loader_sha256"), "usb")
    ports = item["port_numbers"]
    if not isinstance(ports, list) or not ports or len(ports) > MAX_USB_PORT_DEPTH:
        raise Nano3FixtureFirstUsbError(
            "usb.port_numbers must be a nonempty bounded physical port path"
        )
    topology = Nano3FirstUsbTopology(
        vid=_require_integer(item["vid"], "usb.vid", minimum=0, maximum=0xFFFF),
        pid=_require_integer(item["pid"], "usb.pid", minimum=0, maximum=0xFFFF),
        bus=_require_integer(item["bus"], "usb.bus", minimum=1, maximum=0xFFFF),
        port_numbers=tuple(
            _require_integer(port, f"usb.port_numbers[{index}]", minimum=1, maximum=255)
            for index, port in enumerate(ports)
        ),
        loader_sha256=_require_sha256(item["loader_sha256"], "usb.loader_sha256"),
    )
    if topology.vid != K230_VID or topology.pid != K230_PID:
        raise Nano3FixtureFirstUsbError("usb VID/PID is not the pinned K230 identity")
    if topology.loader_sha256 != TRUSTED_READ_LBA_LOADER_SHA256:
        raise Nano3FixtureFirstUsbError("usb loader hash is not the reviewed READ_LBA loader")
    return topology


def _parse_bindings(value: object) -> Nano3FirstUsbReleaseBindings:
    item = _require_object(value, "bindings")
    names = (
        "manifest_sha256",
        "image_sha256",
        "rollback_sha256",
        "recovery_set_binding_sha256",
        "permit_sha256",
        "operation_nonce",
        "contact_readiness_sha256",
    )
    _require_exact_keys(item, names, "bindings")
    values = {name: _require_sha256(item[name], f"bindings.{name}") for name in names}
    return Nano3FirstUsbReleaseBindings(**values)


def _parse_window(value: object, index: int) -> Nano3FirstUsbFingerprintWindow:
    item = _require_object(value, f"fingerprint.windows[{index}]")
    _require_exact_keys(
        item,
        ("name", "offset", "size", "sha256"),
        f"fingerprint.windows[{index}]",
    )
    return Nano3FirstUsbFingerprintWindow(
        name=_require_text(item["name"], f"fingerprint.windows[{index}].name"),
        offset=_require_integer(
            item["offset"],
            f"fingerprint.windows[{index}].offset",
            minimum=0,
            maximum=MAX_COUNTER_VALUE,
        ),
        size=_require_integer(
            item["size"],
            f"fingerprint.windows[{index}].size",
            minimum=1,
            maximum=MAX_FINGERPRINT_WINDOW_BYTES,
        ),
        sha256=_require_sha256(item["sha256"], f"fingerprint.windows[{index}].sha256"),
    )


def _fingerprint_digest_preimage(
    projection: Nano3FirstUsbFingerprintProjection,
) -> Mapping[str, object]:
    return {
        "schema": projection.schema,
        "model": projection.model,
        "profile_revision": projection.profile_revision,
        "geometry": {
            "capacity": projection.capacity,
            "block_size": projection.block_size,
            "erase_size": projection.erase_size,
            "media_type": projection.media_type,
        },
        "windows": [
            {
                "name": window.name,
                "offset": window.offset,
                "size": window.size,
                "sha256": window.sha256,
            }
            for window in projection.windows
        ],
    }


def canonical_k230_fingerprint_projection_bytes(
    projection: Nano3FirstUsbFingerprintProjection,
) -> bytes:
    """Return the exact no-newline preimage used by ``k230_fingerprint`` v1."""

    if type(projection) is not Nano3FirstUsbFingerprintProjection:
        raise Nano3FixtureFirstUsbError("fingerprint projection must be typed facts")
    return _canonical_bytes(
        _fingerprint_digest_preimage(projection),
        "K230 fingerprint projection",
        newline=False,
    )


def compute_k230_fingerprint_projection_sha256(
    projection: Nano3FirstUsbFingerprintProjection,
) -> str:
    """Recompute the public K230 v1 fingerprint digest from exact facts."""

    return hashlib.sha256(canonical_k230_fingerprint_projection_bytes(projection)).hexdigest()


def _parse_fingerprint(value: object) -> Nano3FirstUsbFingerprintProjection:
    item = _require_object(value, "fingerprint")
    _require_exact_keys(
        item,
        (
            "schema",
            "model",
            "profile_revision",
            "verdict",
            "accepted_revision",
            "fingerprint_sha256",
            "geometry",
            "bytes_read",
            "windows",
        ),
        "fingerprint",
    )
    geometry = _require_object(item["geometry"], "fingerprint.geometry")
    _require_exact_keys(
        geometry,
        ("capacity", "block_size", "erase_size", "media_type"),
        "fingerprint.geometry",
    )
    raw_windows = item["windows"]
    if (
        not isinstance(raw_windows, list)
        or not raw_windows
        or len(raw_windows) > MAX_FINGERPRINT_WINDOWS
    ):
        raise Nano3FixtureFirstUsbError("fingerprint windows count is outside the bound")
    projection = Nano3FirstUsbFingerprintProjection(
        schema=_require_text(item["schema"], "fingerprint.schema"),
        model=_require_text(item["model"], "fingerprint.model"),
        profile_revision=_require_text(item["profile_revision"], "fingerprint.profile_revision"),
        verdict=_require_text(item["verdict"], "fingerprint.verdict"),
        accepted_revision=_require_text(item["accepted_revision"], "fingerprint.accepted_revision"),
        fingerprint_sha256=_require_sha256(
            item["fingerprint_sha256"], "fingerprint.fingerprint_sha256"
        ),
        capacity=_require_integer(
            geometry["capacity"],
            "fingerprint.geometry.capacity",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
        block_size=_require_integer(
            geometry["block_size"],
            "fingerprint.geometry.block_size",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
        erase_size=_require_integer(
            geometry["erase_size"],
            "fingerprint.geometry.erase_size",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
        media_type=_require_integer(
            geometry["media_type"],
            "fingerprint.geometry.media_type",
            minimum=0,
            maximum=0xFFFF,
        ),
        bytes_read=_require_integer(
            item["bytes_read"],
            "fingerprint.bytes_read",
            minimum=1,
            maximum=MAX_FINGERPRINT_TOTAL_BYTES,
        ),
        windows=tuple(_parse_window(window, index) for index, window in enumerate(raw_windows)),
    )
    if projection.schema != FINGERPRINT_SCHEMA:
        raise Nano3FixtureFirstUsbError("fingerprint schema is unsupported")
    if projection.model != "nano3":
        raise Nano3FixtureFirstUsbError("fingerprint model is not non-S Nano 3")
    if projection.verdict != "accepted_stock_revision":
        raise Nano3FixtureFirstUsbError("fingerprint verdict is not an accepted revision")
    if projection.media_type != MEDIUM_SPI_NAND:
        raise Nano3FixtureFirstUsbError("fingerprint media is not SPI NAND")
    if compute_k230_fingerprint_projection_sha256(projection) != projection.fingerprint_sha256:
        raise Nano3FixtureFirstUsbError(
            "fingerprint digest does not match the public canonical K230 projection"
        )
    pinned_profile = K230_FINGERPRINT_PROFILES["nano3"]
    if projection.profile_revision != pinned_profile.profile_revision:
        raise Nano3FixtureFirstUsbError(
            "fingerprint profile revision does not match the pinned Nano 3 profile"
        )
    if projection.capacity != pinned_profile.capacity:
        raise Nano3FixtureFirstUsbError(
            "fingerprint capacity does not match the pinned Nano 3 profile"
        )
    if projection.block_size not in pinned_profile.block_sizes:
        raise Nano3FixtureFirstUsbError(
            "fingerprint block size is not admitted by the pinned Nano 3 profile"
        )
    if projection.erase_size not in pinned_profile.erase_sizes:
        raise Nano3FixtureFirstUsbError(
            "fingerprint erase size is not admitted by the pinned Nano 3 profile"
        )
    if (
        projection.block_size > projection.capacity
        or projection.erase_size > projection.capacity
        or projection.capacity % projection.block_size
        or projection.erase_size % projection.block_size
    ):
        raise Nano3FixtureFirstUsbError("fingerprint geometry is internally inconsistent")
    if projection.bytes_read != sum(window.size for window in projection.windows):
        raise Nano3FixtureFirstUsbError("fingerprint bytes_read does not equal window sizes")
    seen_names = set()
    previous_end = 0
    for index, window in enumerate(projection.windows):
        if window.name in seen_names:
            raise Nano3FixtureFirstUsbError("fingerprint window names must be unique")
        if window.offset + window.size > projection.capacity:
            raise Nano3FixtureFirstUsbError("fingerprint window exceeds NAND capacity")
        if index and window.offset < previous_end:
            raise Nano3FixtureFirstUsbError(
                "fingerprint windows must be ordered and non-overlapping"
            )
        seen_names.add(window.name)
        previous_end = window.offset + window.size
    expected_windows = tuple(
        (window.name, window.offset, window.size) for window in pinned_profile.windows
    )
    observed_windows = tuple(
        (window.name, window.offset, window.size) for window in projection.windows
    )
    if observed_windows != expected_windows:
        raise Nano3FixtureFirstUsbError(
            "fingerprint windows do not exactly match the ordered pinned Nano 3 profile"
        )
    accepted_revision = next(
        (
            revision
            for revision in pinned_profile.accepted_revisions
            if revision.key == projection.accepted_revision
        ),
        None,
    )
    if accepted_revision is None:
        raise Nano3FixtureFirstUsbError(
            "fingerprint accepted revision is not pinned for the Nano 3 profile"
        )
    observed_hashes = tuple((window.name, window.sha256) for window in projection.windows)
    if observed_hashes != accepted_revision.window_sha256:
        raise Nano3FixtureFirstUsbError(
            "fingerprint window hashes do not match the claimed accepted revision"
        )
    return projection


def _parse_counter(value: object) -> Nano3FirstUsbCounter:
    item = _require_object(value, "counter")
    _require_exact_keys(
        item,
        ("counter_domain", "predecessor_counter", "observation_counter"),
        "counter",
    )
    counter = Nano3FirstUsbCounter(
        counter_domain=_require_text(item["counter_domain"], "counter.counter_domain"),
        predecessor_counter=_require_integer(
            item["predecessor_counter"],
            "counter.predecessor_counter",
            minimum=0,
            maximum=MAX_COUNTER_VALUE - 1,
        ),
        observation_counter=_require_integer(
            item["observation_counter"],
            "counter.observation_counter",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
    )
    if counter.observation_counter != counter.predecessor_counter + 1:
        raise Nano3FixtureFirstUsbError(
            "observation counter must be exactly predecessor counter plus one"
        )
    return counter


def _parse_timing(value: object) -> Nano3FirstUsbTiming:
    item = _require_object(value, "timing")
    _require_exact_keys(item, ("issued_at_utc", "observed_at_utc", "expires_at_utc"), "timing")
    timing = Nano3FirstUsbTiming(
        issued_at_utc=_require_integer(
            item["issued_at_utc"],
            "timing.issued_at_utc",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
        observed_at_utc=_require_integer(
            item["observed_at_utc"],
            "timing.observed_at_utc",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
        expires_at_utc=_require_integer(
            item["expires_at_utc"],
            "timing.expires_at_utc",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
    )
    if not timing.issued_at_utc <= timing.observed_at_utc < timing.expires_at_utc:
        raise Nano3FixtureFirstUsbError(
            "timing must satisfy issued_at_utc <= observed_at_utc < expires_at_utc"
        )
    if timing.expires_at_utc - timing.issued_at_utc > MAX_NANO3_FIXTURE_FIRST_USB_TTL_S:
        raise Nano3FixtureFirstUsbError("first-USB observation TTL exceeds 30 seconds")
    return timing


def _parse_signer(value: object) -> Nano3FirstUsbSigner:
    item = _require_object(value, "signer")
    _require_exact_keys(
        item,
        ("algorithm", "fixture_key_id", "detached", "role", "purpose"),
        "signer",
    )
    signer = Nano3FirstUsbSigner(
        algorithm=_require_text(item["algorithm"], "signer.algorithm"),
        fixture_key_id=_require_key_id(item["fixture_key_id"], "signer.fixture_key_id"),
        detached=_require_boolean(item["detached"], "signer.detached"),
        role=_require_text(item["role"], "signer.role"),
        purpose=_require_text(item["purpose"], "signer.purpose"),
    )
    if (
        signer.algorithm != "ed25519"
        or signer.detached is not True
        or signer.role != NANO3_FIXTURE_FIRST_USB_SIGNER_ROLE
        or signer.purpose != NANO3_FIXTURE_FIRST_USB_SIGNER_PURPOSE
    ):
        raise Nano3FixtureFirstUsbError("signer algorithm/mode/role/purpose is unsupported")
    return signer


def parse_nano3_fixture_first_usb_observation(
    record_bytes: bytes,
) -> Nano3FixtureFirstUsbObservation:
    """Strictly parse one canonical v1 observation without verifying a signature."""

    if type(record_bytes) is not bytes:
        raise Nano3FixtureFirstUsbError("first-USB observation must be supplied as bytes")
    if not 0 < len(record_bytes) <= MAX_NANO3_FIXTURE_FIRST_USB_RECORD_BYTES:
        raise Nano3FixtureFirstUsbError("first-USB observation size is outside the bound")
    try:
        root = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_float=_reject_non_integer_number,
            parse_constant=_reject_non_integer_number,
        )
    except Nano3FixtureFirstUsbError:
        raise
    except RecursionError as exc:
        raise Nano3FixtureFirstUsbError(
            "first-USB observation nesting exceeds the admitted depth"
        ) from exc
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3FixtureFirstUsbError(f"cannot parse first-USB observation: {exc}") from exc
    _require_bounded_json_depth(root)
    root = _require_object(root, "root")
    if canonical_nano3_fixture_first_usb_observation_bytes(root) != record_bytes:
        raise Nano3FixtureFirstUsbError(
            "first-USB observation is not canonical deterministic ASCII JSON"
        )
    _require_exact_keys(
        root,
        (
            "schema",
            "observation_id",
            "session",
            "fixture",
            "target",
            "usb",
            "bindings",
            "fingerprint",
            "counter",
            "timing",
            "signer",
        ),
        "root",
    )
    if root["schema"] != NANO3_FIXTURE_FIRST_USB_OBSERVATION_SCHEMA:
        raise Nano3FixtureFirstUsbError("first-USB observation schema is unsupported")
    fixture = _parse_fixture(root["fixture"])
    target = _parse_target(root["target"])
    if (
        compute_nano3_fixture_label_correlation_sha256(fixture, target)
        != target.device_identity_digest
    ):
        raise Nano3FixtureFirstUsbError(
            "target fixture-label correlation digest does not match its canonical preimage"
        )
    fingerprint = _parse_fingerprint(root["fingerprint"])
    signer = _parse_signer(root["signer"])
    if signer.fixture_key_id != fixture.fixture_key_id:
        raise Nano3FixtureFirstUsbError("signer and fixture key IDs differ")
    if fingerprint.model != target.model or fingerprint.profile_revision != target.profile_revision:
        raise Nano3FixtureFirstUsbError(
            "fingerprint model/profile does not match the target binding"
        )
    return Nano3FixtureFirstUsbObservation(
        schema=NANO3_FIXTURE_FIRST_USB_OBSERVATION_SCHEMA,
        observation_id=_require_uuid(root["observation_id"], "observation_id"),
        session=_parse_session(root["session"]),
        fixture=fixture,
        target=target,
        usb=_parse_usb(root["usb"]),
        bindings=_parse_bindings(root["bindings"]),
        fingerprint=fingerprint,
        counter=_parse_counter(root["counter"]),
        timing=_parse_timing(root["timing"]),
        signer=signer,
    )


def _observation_projection(
    expected: Nano3FixtureFirstUsbExpectedBindings,
) -> Mapping[str, object]:
    fingerprint = expected.fingerprint
    return {
        "schema": NANO3_FIXTURE_FIRST_USB_OBSERVATION_SCHEMA,
        "observation_id": expected.observation_id,
        "session": {
            "session_id": expected.session.session_id,
            "host_challenge": expected.session.host_challenge,
        },
        "fixture": expected.fixture.__dict__,
        "target": expected.target.__dict__,
        "usb": {
            "vid": expected.usb.vid,
            "pid": expected.usb.pid,
            "bus": expected.usb.bus,
            "port_numbers": list(expected.usb.port_numbers),
            "loader_sha256": expected.usb.loader_sha256,
        },
        "bindings": expected.bindings.__dict__,
        "fingerprint": {
            "schema": fingerprint.schema,
            "model": fingerprint.model,
            "profile_revision": fingerprint.profile_revision,
            "verdict": fingerprint.verdict,
            "accepted_revision": fingerprint.accepted_revision,
            "fingerprint_sha256": fingerprint.fingerprint_sha256,
            "geometry": {
                "capacity": fingerprint.capacity,
                "block_size": fingerprint.block_size,
                "erase_size": fingerprint.erase_size,
                "media_type": fingerprint.media_type,
            },
            "bytes_read": fingerprint.bytes_read,
            "windows": [window.__dict__ for window in fingerprint.windows],
        },
        "counter": expected.counter.__dict__,
        "timing": expected.timing.__dict__,
        "signer": {
            "algorithm": "ed25519",
            "fixture_key_id": expected.fixture.fixture_key_id,
            "detached": True,
            "role": NANO3_FIXTURE_FIRST_USB_SIGNER_ROLE,
            "purpose": NANO3_FIXTURE_FIRST_USB_SIGNER_PURPOSE,
        },
    }


def _validate_expected_bindings(
    expected: Nano3FixtureFirstUsbExpectedBindings,
) -> Nano3FixtureFirstUsbObservation:
    if type(expected) is not Nano3FixtureFirstUsbExpectedBindings:
        raise Nano3FixtureFirstUsbError(
            "expected_bindings must be complete typed independent expectations"
        )
    exact_nested_types = (
        (expected.session, Nano3FirstUsbSession, "session"),
        (expected.fixture, Nano3FirstUsbFixtureIdentity, "fixture"),
        (expected.target, Nano3FirstUsbTargetIdentity, "target"),
        (expected.usb, Nano3FirstUsbTopology, "usb"),
        (expected.bindings, Nano3FirstUsbReleaseBindings, "bindings"),
        (expected.fingerprint, Nano3FirstUsbFingerprintProjection, "fingerprint"),
        (expected.counter, Nano3FirstUsbCounter, "counter"),
        (expected.timing, Nano3FirstUsbTiming, "timing"),
    )
    for value, expected_type, name in exact_nested_types:
        if type(value) is not expected_type:
            raise Nano3FixtureFirstUsbError(
                f"expected_bindings.{name} must have its exact typed facts class"
            )
    if type(expected.usb.port_numbers) is not tuple:
        raise Nano3FixtureFirstUsbError("expected_bindings.usb.port_numbers must be an exact tuple")
    if type(expected.fingerprint.windows) is not tuple or any(
        type(window) is not Nano3FirstUsbFingerprintWindow
        for window in expected.fingerprint.windows
    ):
        raise Nano3FixtureFirstUsbError(
            "expected_bindings.fingerprint.windows must contain exact typed window facts"
        )
    try:
        projection = _observation_projection(expected)
        canonical = canonical_nano3_fixture_first_usb_observation_bytes(projection)
    except Nano3FixtureFirstUsbError:
        raise
    except (AttributeError, TypeError, ValueError) as exc:
        raise Nano3FixtureFirstUsbError(
            f"expected_bindings contain malformed typed facts: {exc}"
        ) from exc
    return parse_nano3_fixture_first_usb_observation(canonical)


def build_nano3_fixture_first_usb_observation(
    expected_bindings: Nano3FixtureFirstUsbExpectedBindings,
) -> bytes:
    """Build canonical first-USB bytes from one exact typed expected record."""

    _validate_expected_bindings(expected_bindings)
    return canonical_nano3_fixture_first_usb_observation_bytes(
        _observation_projection(expected_bindings)
    )


def _ed25519_add(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = first
    x2, y2 = second
    product = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_FIELD
    denominator_x = (1 + product) % _ED25519_FIELD
    denominator_y = (1 - product) % _ED25519_FIELD
    if denominator_x == 0 or denominator_y == 0:
        raise Nano3FixtureFirstUsbError("Ed25519 public encoding has singular group arithmetic")
    x3 = (x1 * y2 + y1 * x2) * pow(denominator_x, _ED25519_FIELD - 2, _ED25519_FIELD)
    y3 = (y1 * y2 + x1 * x2) * pow(denominator_y, _ED25519_FIELD - 2, _ED25519_FIELD)
    return x3 % _ED25519_FIELD, y3 % _ED25519_FIELD


def _ed25519_multiply(scalar: int, point: Tuple[int, int]) -> Tuple[int, int]:
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed25519_add(result, addend)
        addend = _ed25519_add(addend, addend)
        scalar >>= 1
    return result


def _validate_ed25519_public_encoding(encoded: bytes, context: str) -> None:
    """Require a canonical nonidentity point in the prime-order subgroup."""

    if type(encoded) is not bytes or len(encoded) != NANO3_FIXTURE_FIRST_USB_PUBLIC_KEY_BYTES:
        raise Nano3FixtureFirstUsbError(f"{context} must be exactly 32 raw bytes")
    encoded_value = int.from_bytes(encoded, "little")
    sign = encoded_value >> 255
    y = encoded_value & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise Nano3FixtureFirstUsbError(f"{context} is a non-canonical Ed25519 encoding")
    y_squared = y * y % _ED25519_FIELD
    numerator = (y_squared - 1) % _ED25519_FIELD
    denominator = (_ED25519_D * y_squared + 1) % _ED25519_FIELD
    if denominator == 0:
        raise Nano3FixtureFirstUsbError(f"{context} is not an Ed25519 curve point")
    x_squared = numerator * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD) % _ED25519_FIELD
    x = pow(x_squared, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x_squared:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x_squared:
        raise Nano3FixtureFirstUsbError(f"{context} is not an Ed25519 curve point")
    if x == 0 and sign:
        raise Nano3FixtureFirstUsbError(f"{context} uses a non-canonical Ed25519 sign bit")
    if x & 1 != sign:
        x = _ED25519_FIELD - x
    point = (x, y)
    if _ed25519_multiply(8, point) == (0, 1):
        raise Nano3FixtureFirstUsbError(f"{context} is a small-order Ed25519 point")
    if _ed25519_multiply(_ED25519_SUBGROUP_ORDER, point) != (0, 1):
        raise Nano3FixtureFirstUsbError(f"{context} is not in the prime-order Ed25519 subgroup")


def _validate_ed25519_signature_encoding(signature: bytes, context: str) -> None:
    if type(signature) is not bytes or len(signature) != NANO3_FIXTURE_FIRST_USB_SIGNATURE_BYTES:
        raise Nano3FixtureFirstUsbError(
            f"{context} must be exactly 64 raw bytes for a detached signature"
        )
    _validate_ed25519_public_encoding(signature[:32], f"{context}.R")
    if int.from_bytes(signature[32:], "little") >= _ED25519_SUBGROUP_ORDER:
        raise Nano3FixtureFirstUsbError(f"{context}.S is not a canonical Ed25519 scalar")


def _verify_fixture_signature(
    *,
    record_bytes: bytes,
    signature: bytes,
    fixture_public_key: bytes,
    expected_key_id: str,
) -> str:
    if type(record_bytes) is not bytes:
        raise Nano3FixtureFirstUsbError("signed observation must be supplied as bytes")
    if not 0 < len(record_bytes) <= MAX_NANO3_FIXTURE_FIRST_USB_RECORD_BYTES:
        raise Nano3FixtureFirstUsbError("signed observation size is outside the bound")
    _validate_ed25519_signature_encoding(signature, "detached signature")
    _validate_ed25519_public_encoding(fixture_public_key, "fixture public key")
    expected_key_id = _require_key_id(expected_key_id, "expected fixture key ID")
    derived_key_id = "ed25519-sha256:" + hashlib.sha256(fixture_public_key).hexdigest()
    if derived_key_id != expected_key_id:
        raise Nano3FixtureFirstUsbError(
            "fixture public key does not match the independently expected key ID"
        )
    try:
        Ed25519PublicKey.from_public_bytes(fixture_public_key).verify(signature, record_bytes)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise Nano3FixtureFirstUsbError("first-USB detached Ed25519 signature is invalid") from exc
    return derived_key_id


def verify_nano3_fixture_first_usb_observation(
    *,
    record_bytes: bytes,
    signature: bytes,
    fixture_public_key: bytes,
    expected_bindings: Nano3FixtureFirstUsbExpectedBindings,
    verification_time_utc: int,
) -> Nano3FixtureFirstUsbObservationFacts:
    """Verify exact first-USB facts without granting contact or mutation authority."""

    # Parsing is deliberately first: malformed or oversized attacker input is
    # rejected before Ed25519 verification performs any work.
    observation = parse_nano3_fixture_first_usb_observation(record_bytes)
    expected = _validate_expected_bindings(expected_bindings)
    verification_time = _require_integer(
        verification_time_utc,
        "verification_time_utc",
        minimum=1,
        maximum=MAX_COUNTER_VALUE,
    )
    derived_key_id = _verify_fixture_signature(
        record_bytes=record_bytes,
        signature=signature,
        fixture_public_key=fixture_public_key,
        expected_key_id=expected_bindings.fixture.fixture_key_id,
    )
    if observation.signer.fixture_key_id != derived_key_id:
        raise Nano3FixtureFirstUsbError(
            "signed observation key ID does not match the verified fixture key"
        )
    if observation != expected:
        raise Nano3FixtureFirstUsbError(
            "first-USB observation differs from independently expected bindings"
        )
    timing = observation.timing
    if verification_time < timing.issued_at_utc - MAX_NANO3_FIXTURE_FIRST_USB_FUTURE_SKEW_S:
        raise Nano3FixtureFirstUsbError("first-USB issue time exceeds future-clock skew")
    if verification_time >= timing.expires_at_utc:
        raise Nano3FixtureFirstUsbError("first-USB observation has expired")
    if timing.observed_at_utc - verification_time > MAX_NANO3_FIXTURE_FIRST_USB_FUTURE_SKEW_S:
        raise Nano3FixtureFirstUsbError("first-USB observed time exceeds future-clock skew")
    if verification_time - timing.observed_at_utc >= MAX_NANO3_FIXTURE_FIRST_USB_LIVE_AGE_S:
        raise Nano3FixtureFirstUsbError(
            "first-USB observation is outside the strict live-age bound"
        )
    return Nano3FixtureFirstUsbObservationFacts(
        observation=observation,
        observation_sha256=hashlib.sha256(record_bytes).hexdigest(),
        fixture_public_key_sha256=hashlib.sha256(fixture_public_key).hexdigest(),
        verification_time_utc=verification_time,
    )


__all__ = [
    "NANO3_FIXTURE_FIRST_USB_OBSERVATION_SCHEMA",
    "NANO3_FIXTURE_FIRST_USB_SIGNER_ROLE",
    "NANO3_FIXTURE_FIRST_USB_SIGNER_PURPOSE",
    "NANO3_FIXTURE_FIRST_USB_IDENTITY_ORIGIN",
    "NANO3_FIXTURE_FIRST_USB_IDENTITY_ASSURANCE",
    "NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_METHOD",
    "NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_PREIMAGE_SCOPE",
    "NANO3_FIXTURE_FIRST_USB_LABEL_CORRELATION_SCHEMA",
    "NANO3_FIXTURE_FIRST_USB_MANUFACTURER_EVIDENCE_METHOD",
    "NANO3_FIXTURE_FIRST_USB_SIGNATURE_BYTES",
    "NANO3_FIXTURE_FIRST_USB_PUBLIC_KEY_BYTES",
    "MAX_NANO3_FIXTURE_FIRST_USB_RECORD_BYTES",
    "MAX_NANO3_FIXTURE_FIRST_USB_TTL_S",
    "MAX_NANO3_FIXTURE_FIRST_USB_LIVE_AGE_S",
    "MAX_NANO3_FIXTURE_FIRST_USB_FUTURE_SKEW_S",
    "MAX_NANO3_FIXTURE_FIRST_USB_JSON_DEPTH",
    "Nano3FixtureFirstUsbError",
    "Nano3FirstUsbSession",
    "Nano3FirstUsbFixtureIdentity",
    "Nano3FirstUsbTargetIdentity",
    "Nano3FirstUsbTopology",
    "Nano3FirstUsbReleaseBindings",
    "Nano3FirstUsbFingerprintWindow",
    "Nano3FirstUsbFingerprintProjection",
    "Nano3FirstUsbCounter",
    "Nano3FirstUsbTiming",
    "Nano3FirstUsbSigner",
    "Nano3FixtureFirstUsbObservation",
    "Nano3FixtureFirstUsbExpectedBindings",
    "Nano3FixtureFirstUsbObservationFacts",
    "canonical_nano3_fixture_first_usb_observation_bytes",
    "canonical_nano3_fixture_label_correlation_bytes",
    "compute_nano3_fixture_label_correlation_sha256",
    "canonical_k230_fingerprint_projection_bytes",
    "compute_k230_fingerprint_projection_sha256",
    "build_nano3_fixture_first_usb_observation",
    "parse_nano3_fixture_first_usb_observation",
    "verify_nano3_fixture_first_usb_observation",
]
