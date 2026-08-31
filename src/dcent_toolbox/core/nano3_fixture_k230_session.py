# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""One-shot BootROM-to-held-session acquisition for a Nano 3 fixture.

This adapter runs only on the independently controlled fixture.  It consumes
one already-open BootROM transport at a pinned physical USB path, uploads the
reviewed loader, requires same-path loader re-enumeration, obtains a fresh
read-only Nano 3 fingerprint, signs and self-verifies the short-lived first-USB
observation, and registers the fresh transport privately with the exact fixture
agent, complete boundary adapter, and recovery-first executor.

The returned value contains evidence bytes and no USB handle.  The module is
not a listener, host CLI route, physical interlock, durable counter, trusted
clock, key store, or device-contact authority.  Those are deployment inputs
and qualification gates, not claims made by this reference implementation.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field, replace
from typing import Callable, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.k230_fingerprint import (
    FINGERPRINT_SCHEMA,
    K230_FINGERPRINT_PROFILES,
    TRUSTED_READ_LBA_LOADER_SHA256,
    K230FingerprintError,
    K230FingerprintResult,
    fingerprint_device,
)
from dcent_toolbox.core.nano3_fixture_agent import (
    Nano3FixtureAgent,
    Nano3FixtureAgentError,
    Nano3FixtureHeldSessionFacts,
)
from dcent_toolbox.core.nano3_fixture_boundary_bundle import (
    Nano3FixtureEraseBoundaryAdapter,
)
from dcent_toolbox.core.nano3_fixture_first_usb import (
    MAX_COUNTER_VALUE,
    MAX_NANO3_FIXTURE_FIRST_USB_TTL_S,
    Nano3FirstUsbCounter,
    Nano3FirstUsbFingerprintProjection,
    Nano3FirstUsbFingerprintWindow,
    Nano3FirstUsbFixtureIdentity,
    Nano3FirstUsbReleaseBindings,
    Nano3FirstUsbSession,
    Nano3FirstUsbTargetIdentity,
    Nano3FirstUsbTiming,
    Nano3FirstUsbTopology,
    Nano3FixtureFirstUsbError,
    Nano3FixtureFirstUsbExpectedBindings,
    Nano3FixtureFirstUsbObservationFacts,
    build_nano3_fixture_first_usb_observation,
    compute_k230_fingerprint_projection_sha256,
    verify_nano3_fixture_first_usb_observation,
)
from dcent_toolbox.core.nano3_fixture_k230_executor import (
    NANO3_FIXTURE_K230_EXECUTOR_MODEL,
    NANO3_FIXTURE_K230_EXECUTOR_PROFILE_SCHEMA,
    Nano3FixtureK230Executor,
    Nano3FixtureK230ExecutorError,
    Nano3FixtureK230ExecutorProfile,
    canonical_nano3_fixture_k230_live_fingerprint_bytes,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_profile import (
    NANO3_FIXTURE_K230_ACQUISITION_PROFILE_SCHEMA,
    NANO3_FIXTURE_K230_MAX_USB_PORT_DEPTH,
    Nano3FixtureK230AcquisitionProfile,
    Nano3FixtureK230AcquisitionProfileError,
    canonical_nano3_fixture_k230_acquisition_profile_bytes as _canonical_acquisition_profile_bytes,
)
from dcent_toolbox.transport.k230_kburn import (
    DEV_BROM,
    DEV_UBOOT,
    K230_PID,
    K230_VID,
    K230Error,
    K230Kburn,
    K230UsbTopology,
    MEDIUM_SPI_NAND,
)


NANO3_FIXTURE_K230_ACQUISITION_TICKET_SCHEMA = "dcent.nano3.fixture-k230-acquisition-ticket.v1"
NANO3_FIXTURE_K230_REENUMERATION_TIMEOUT_SECONDS = 10
NANO3_FIXTURE_K230_REENUMERATION_POLL_SECONDS = 0.25
NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_TTL_S = 30
NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_BYTES = 32 * 1024


class Nano3FixtureK230SessionError(RuntimeError):
    """The fixture could not establish one exact held Nano 3 USB session."""


@dataclass(frozen=True)
class Nano3FixtureK230AcquisitionTicket:
    schema: str
    profile_sha256: str
    observation_id: str
    session: Nano3FirstUsbSession
    bindings: Nano3FirstUsbReleaseBindings
    counter: Nano3FirstUsbCounter
    global_consumption_receipt_sha256: str
    issued_at_utc: int
    expires_at_utc: int
    requester_key_id: str


@dataclass(frozen=True)
class Nano3FixtureK230AcquiredSession:
    first_usb_record_bytes: bytes
    first_usb_signature: bytes
    first_usb_facts: Nano3FixtureFirstUsbObservationFacts
    held_session_facts: Nano3FixtureHeldSessionFacts
    live_fingerprint_bytes: bytes
    session_registered: bool = field(default=True, init=False)
    host_usb_transport: None = field(default=None, init=False)
    physical_fixture_proven: bool = field(default=False, init=False)
    physical_usb_custody_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    durable_counter_proven: bool = field(default=False, init=False)
    authorizes_host_device_contact: bool = field(default=False, init=False)
    authorizes_host_mutation: bool = field(default=False, init=False)


Nano3FixtureK230FirstUsbSigner = Callable[[bytes], bytes]
Nano3FixtureK230Clock = Callable[[], int]


def _canonical(value: object) -> bytes:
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
        raise Nano3FixtureK230SessionError(
            f"K230 acquisition canonicalization failed: {exc}"
        ) from exc


def _sha256(value: object, context: str) -> str:
    if type(value) is not str or len(value) != 64:
        raise Nano3FixtureK230SessionError(f"{context} must be lowercase SHA-256")
    try:
        int(value, 16)
    except ValueError as exc:
        raise Nano3FixtureK230SessionError(f"{context} must be lowercase SHA-256") from exc
    if value != value.lower():
        raise Nano3FixtureK230SessionError(f"{context} must be lowercase SHA-256")
    return value


def _clock_value(value: object, context: str) -> int:
    if type(value) is not int or not 1 <= value <= MAX_COUNTER_VALUE:
        raise Nano3FixtureK230SessionError(f"{context} must be a positive bounded integer")
    return value


def canonical_nano3_fixture_k230_acquisition_profile_bytes(
    profile: Nano3FixtureK230AcquisitionProfile,
) -> bytes:
    """Preserve the contact-side session error contract for legacy callers."""

    try:
        return _canonical_acquisition_profile_bytes(profile)
    except Nano3FixtureK230AcquisitionProfileError as exc:
        raise Nano3FixtureK230SessionError(str(exc)) from exc


def nano3_fixture_k230_acquisition_profile_sha256(
    profile: Nano3FixtureK230AcquisitionProfile,
) -> str:
    return hashlib.sha256(
        canonical_nano3_fixture_k230_acquisition_profile_bytes(profile)
    ).hexdigest()


def canonical_nano3_fixture_k230_acquisition_ticket_bytes(
    ticket: Nano3FixtureK230AcquisitionTicket,
) -> bytes:
    """Return the exact requester-signed pre-contact acquisition ticket."""

    if type(ticket) is not Nano3FixtureK230AcquisitionTicket:
        raise Nano3FixtureK230SessionError("exact K230 acquisition ticket is required")
    if type(ticket.session) is not Nano3FirstUsbSession:
        raise Nano3FixtureK230SessionError("acquisition session facts are not exact")
    if type(ticket.bindings) is not Nano3FirstUsbReleaseBindings:
        raise Nano3FixtureK230SessionError("acquisition release bindings are not exact")
    if type(ticket.counter) is not Nano3FirstUsbCounter:
        raise Nano3FixtureK230SessionError("acquisition counter facts are not exact")
    return _canonical(
        {
            "schema": ticket.schema,
            "profile_sha256": ticket.profile_sha256,
            "observation_id": ticket.observation_id,
            "session": {
                "session_id": ticket.session.session_id,
                "host_challenge": ticket.session.host_challenge,
            },
            "bindings": {
                "manifest_sha256": ticket.bindings.manifest_sha256,
                "image_sha256": ticket.bindings.image_sha256,
                "rollback_sha256": ticket.bindings.rollback_sha256,
                "recovery_set_binding_sha256": (ticket.bindings.recovery_set_binding_sha256),
                "permit_sha256": ticket.bindings.permit_sha256,
                "operation_nonce": ticket.bindings.operation_nonce,
                "contact_readiness_sha256": (ticket.bindings.contact_readiness_sha256),
            },
            "counter": {
                "counter_domain": ticket.counter.counter_domain,
                "predecessor_counter": ticket.counter.predecessor_counter,
                "observation_counter": ticket.counter.observation_counter,
            },
            "global_consumption_receipt_sha256": (ticket.global_consumption_receipt_sha256),
            "issued_at_utc": ticket.issued_at_utc,
            "expires_at_utc": ticket.expires_at_utc,
            "requester": {
                "algorithm": "ed25519",
                "requester_key_id": ticket.requester_key_id,
                "detached": True,
            },
        }
    )


def _reject_duplicate_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230SessionError(
                "K230 acquisition ticket contains duplicate JSON keys"
            )
        result[key] = value
    return result


def _json_object(value: object, context: str) -> dict[str, object]:
    if type(value) is not dict:
        raise Nano3FixtureK230SessionError(f"{context} must be an exact JSON object")
    return value


def _json_keys(value: dict[str, object], expected: set[str], context: str) -> None:
    if set(value) != expected:
        raise Nano3FixtureK230SessionError(f"{context} has unknown or missing fields")


def _json_string(value: object, context: str) -> str:
    if type(value) is not str or not value or len(value) > 512 or not value.isascii():
        raise Nano3FixtureK230SessionError(f"{context} must be bounded ASCII text")
    return value


def _json_integer(value: object, context: str, *, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= MAX_COUNTER_VALUE:
        raise Nano3FixtureK230SessionError(f"{context} must be a bounded integer")
    return value


def parse_nano3_fixture_k230_acquisition_ticket(
    record_bytes: bytes,
) -> Nano3FixtureK230AcquisitionTicket:
    """Parse only the exact canonical acquisition-ticket JSON shape."""

    if type(record_bytes) is not bytes or not (
        0 < len(record_bytes) <= NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_BYTES
    ):
        raise Nano3FixtureK230SessionError(
            "K230 acquisition ticket must be bounded immutable bytes"
        )
    try:
        root = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_reject_duplicate_json_pairs,
        )
    except Nano3FixtureK230SessionError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230SessionError(
            f"K230 acquisition ticket is invalid JSON: {exc}"
        ) from exc
    item = _json_object(root, "acquisition ticket")
    _json_keys(
        item,
        {
            "schema",
            "profile_sha256",
            "observation_id",
            "session",
            "bindings",
            "counter",
            "global_consumption_receipt_sha256",
            "issued_at_utc",
            "expires_at_utc",
            "requester",
        },
        "acquisition ticket",
    )
    session = _json_object(item["session"], "acquisition ticket session")
    _json_keys(session, {"session_id", "host_challenge"}, "acquisition ticket session")
    bindings = _json_object(item["bindings"], "acquisition ticket bindings")
    _json_keys(
        bindings,
        {
            "manifest_sha256",
            "image_sha256",
            "rollback_sha256",
            "recovery_set_binding_sha256",
            "permit_sha256",
            "operation_nonce",
            "contact_readiness_sha256",
        },
        "acquisition ticket bindings",
    )
    counter = _json_object(item["counter"], "acquisition ticket counter")
    _json_keys(
        counter,
        {"counter_domain", "predecessor_counter", "observation_counter"},
        "acquisition ticket counter",
    )
    requester = _json_object(item["requester"], "acquisition ticket requester")
    _json_keys(
        requester,
        {"algorithm", "requester_key_id", "detached"},
        "acquisition ticket requester",
    )
    if requester["algorithm"] != "ed25519" or requester["detached"] is not True:
        raise Nano3FixtureK230SessionError("acquisition ticket requester must use detached Ed25519")
    ticket = Nano3FixtureK230AcquisitionTicket(
        schema=_json_string(item["schema"], "acquisition ticket schema"),
        profile_sha256=_sha256(item["profile_sha256"], "acquisition ticket profile SHA-256"),
        observation_id=_json_string(item["observation_id"], "acquisition observation ID"),
        session=Nano3FirstUsbSession(
            session_id=_json_string(session["session_id"], "acquisition session ID"),
            host_challenge=_sha256(session["host_challenge"], "acquisition host challenge"),
        ),
        bindings=Nano3FirstUsbReleaseBindings(
            manifest_sha256=_sha256(bindings["manifest_sha256"], "acquisition manifest SHA-256"),
            image_sha256=_sha256(bindings["image_sha256"], "acquisition image SHA-256"),
            rollback_sha256=_sha256(bindings["rollback_sha256"], "acquisition rollback SHA-256"),
            recovery_set_binding_sha256=_sha256(
                bindings["recovery_set_binding_sha256"],
                "acquisition recovery-set SHA-256",
            ),
            permit_sha256=_sha256(bindings["permit_sha256"], "acquisition permit SHA-256"),
            operation_nonce=_sha256(bindings["operation_nonce"], "acquisition operation nonce"),
            contact_readiness_sha256=_sha256(
                bindings["contact_readiness_sha256"],
                "acquisition contact-readiness SHA-256",
            ),
        ),
        counter=Nano3FirstUsbCounter(
            counter_domain=_json_string(counter["counter_domain"], "acquisition counter domain"),
            predecessor_counter=_json_integer(
                counter["predecessor_counter"],
                "acquisition predecessor counter",
            ),
            observation_counter=_json_integer(
                counter["observation_counter"],
                "acquisition observation counter",
                minimum=1,
            ),
        ),
        global_consumption_receipt_sha256=_sha256(
            item["global_consumption_receipt_sha256"],
            "acquisition global-consumption receipt SHA-256",
        ),
        issued_at_utc=_json_integer(
            item["issued_at_utc"], "acquisition ticket issue time", minimum=1
        ),
        expires_at_utc=_json_integer(
            item["expires_at_utc"], "acquisition ticket expiry time", minimum=1
        ),
        requester_key_id=_json_string(
            requester["requester_key_id"], "acquisition requester key ID"
        ),
    )
    if canonical_nano3_fixture_k230_acquisition_ticket_bytes(ticket) != record_bytes:
        raise Nano3FixtureK230SessionError("K230 acquisition ticket is not canonical JSON")
    return ticket


def _synthetic_fingerprint(
    accepted_revision: str,
) -> Nano3FirstUsbFingerprintProjection:
    profile = K230_FINGERPRINT_PROFILES[NANO3_FIXTURE_K230_EXECUTOR_MODEL]
    revision = next(
        (item for item in profile.accepted_revisions if item.key == accepted_revision),
        None,
    )
    if revision is None:
        raise Nano3FixtureK230SessionError(
            "acquisition boundary profile does not pin an accepted Nano 3 revision"
        )
    hashes = revision.hashes()
    projection = Nano3FirstUsbFingerprintProjection(
        schema=FINGERPRINT_SCHEMA,
        model=profile.model,
        profile_revision=profile.profile_revision,
        verdict="accepted_stock_revision",
        accepted_revision=revision.key,
        fingerprint_sha256="0" * 64,
        capacity=profile.capacity,
        block_size=profile.block_sizes[0],
        erase_size=profile.erase_sizes[0],
        media_type=MEDIUM_SPI_NAND,
        bytes_read=sum(item.size for item in profile.windows),
        windows=tuple(
            Nano3FirstUsbFingerprintWindow(
                name=item.name,
                offset=item.offset,
                size=item.size,
                sha256=hashes[item.name],
            )
            for item in profile.windows
        ),
    )
    return replace(
        projection,
        fingerprint_sha256=compute_k230_fingerprint_projection_sha256(projection),
    )


def _expected_bindings(
    *,
    profile: Nano3FixtureK230AcquisitionProfile,
    ticket: Nano3FixtureK230AcquisitionTicket,
    fingerprint: Nano3FirstUsbFingerprintProjection,
    timing: Nano3FirstUsbTiming,
) -> Nano3FixtureFirstUsbExpectedBindings:
    return Nano3FixtureFirstUsbExpectedBindings(
        observation_id=ticket.observation_id,
        session=ticket.session,
        fixture=profile.fixture,
        target=profile.target,
        usb=Nano3FirstUsbTopology(
            vid=K230_VID,
            pid=K230_PID,
            bus=profile.usb_bus,
            port_numbers=profile.usb_port_numbers,
            loader_sha256=profile.loader_sha256,
        ),
        bindings=ticket.bindings,
        fingerprint=fingerprint,
        counter=ticket.counter,
        timing=timing,
    )


def _validate_profile(
    value: Nano3FixtureK230AcquisitionProfile,
    *,
    agent: Nano3FixtureAgent,
    boundary_adapter: Nano3FixtureEraseBoundaryAdapter,
) -> Nano3FixtureK230AcquisitionProfile:
    if type(value) is not Nano3FixtureK230AcquisitionProfile:
        raise Nano3FixtureK230SessionError("exact K230 acquisition profile is required")
    if value.schema != NANO3_FIXTURE_K230_ACQUISITION_PROFILE_SCHEMA:
        raise Nano3FixtureK230SessionError("K230 acquisition profile schema mismatch")
    if type(value.usb_bus) is not int or not 1 <= value.usb_bus <= 255:
        raise Nano3FixtureK230SessionError("acquisition USB bus is invalid")
    if (
        type(value.usb_port_numbers) is not tuple
        or not 1 <= len(value.usb_port_numbers) <= NANO3_FIXTURE_K230_MAX_USB_PORT_DEPTH
        or any(type(item) is not int or not 1 <= item <= 255 for item in value.usb_port_numbers)
    ):
        raise Nano3FixtureK230SessionError("acquisition USB port path is invalid")
    if value.loader_sha256 != TRUSTED_READ_LBA_LOADER_SHA256:
        raise Nano3FixtureK230SessionError(
            "acquisition loader digest is not the reviewed READ_LBA loader"
        )
    if type(value.fixture) is not Nano3FirstUsbFixtureIdentity:
        raise Nano3FixtureK230SessionError("exact first-USB fixture identity is required")
    if type(value.target) is not Nano3FirstUsbTargetIdentity:
        raise Nano3FixtureK230SessionError("exact first-USB target identity is required")
    if type(value.fixture_public_key) is not bytes or len(value.fixture_public_key) != 32:
        raise Nano3FixtureK230SessionError("fixture public key must be exactly 32 raw bytes")
    key_id = "ed25519-sha256:" + hashlib.sha256(value.fixture_public_key).hexdigest()
    if value.fixture.fixture_key_id != key_id:
        raise Nano3FixtureK230SessionError(
            "first-USB fixture key ID differs from the pinned public key"
        )

    endpoint = agent.endpoint_profile
    boundary = boundary_adapter.profile
    if (
        type(endpoint.requester_public_key) is not bytes
        or len(endpoint.requester_public_key) != 32
        or endpoint.requester_key_id
        != "ed25519-sha256:" + hashlib.sha256(endpoint.requester_public_key).hexdigest()
    ):
        raise Nano3FixtureK230SessionError(
            "acquisition requester key differs from the pinned endpoint identity"
        )
    if (
        value.fixture.fixture_id != endpoint.fixture_asset_id
        or value.fixture.controller_firmware_sha256 != endpoint.controller_firmware_sha256
        or value.fixture.fixture_key_id != endpoint.fixture_key_id
        or value.fixture_public_key != endpoint.fixture_public_key
        or value.fixture.fixture_id != boundary.fixture_asset_id
        or value.fixture.controller_firmware_sha256 != boundary.controller_firmware_sha256
        or value.target.model != NANO3_FIXTURE_K230_EXECUTOR_MODEL
        or value.target.profile_revision != boundary.fingerprint_profile_revision
        or value.target.hardware_revision != boundary.hardware_revision
        or value.target.manufacturer != boundary.manufacturer
    ):
        raise Nano3FixtureK230SessionError(
            "acquisition identities differ from the pinned agent/boundary deployment"
        )

    dummy = Nano3FixtureK230AcquisitionTicket(
        schema=NANO3_FIXTURE_K230_ACQUISITION_TICKET_SCHEMA,
        profile_sha256=nano3_fixture_k230_acquisition_profile_sha256(value),
        observation_id="00000000-0000-4000-8000-000000000001",
        session=Nano3FirstUsbSession(
            session_id="00000000-0000-4000-8000-000000000002",
            host_challenge="1" * 64,
        ),
        bindings=Nano3FirstUsbReleaseBindings(
            manifest_sha256="2" * 64,
            image_sha256="3" * 64,
            rollback_sha256="4" * 64,
            recovery_set_binding_sha256="5" * 64,
            permit_sha256="6" * 64,
            operation_nonce="7" * 64,
            contact_readiness_sha256="8" * 64,
        ),
        counter=Nano3FirstUsbCounter(
            counter_domain="fixture-first-usb",
            predecessor_counter=0,
            observation_counter=1,
        ),
        global_consumption_receipt_sha256="9" * 64,
        issued_at_utc=1,
        expires_at_utc=2,
        requester_key_id=endpoint.requester_key_id,
    )
    try:
        build_nano3_fixture_first_usb_observation(
            _expected_bindings(
                profile=value,
                ticket=dummy,
                fingerprint=_synthetic_fingerprint(boundary.accepted_stock_revision),
                timing=Nano3FirstUsbTiming(1, 1, 2),
            )
        )
    except Nano3FixtureFirstUsbError as exc:
        raise Nano3FixtureK230SessionError(
            f"acquisition identity profile is invalid: {exc}"
        ) from exc
    return value


def validate_nano3_fixture_k230_acquisition_profile(
    profile: Nano3FixtureK230AcquisitionProfile,
    *,
    agent: Nano3FixtureAgent,
    boundary_adapter: Nano3FixtureEraseBoundaryAdapter,
) -> Nano3FixtureK230AcquisitionProfile:
    """Validate one exact acquisition deployment without contacting USB."""

    return _validate_profile(
        profile,
        agent=agent,
        boundary_adapter=boundary_adapter,
    )


def _validate_ticket(
    value: Nano3FixtureK230AcquisitionTicket,
    *,
    profile: Nano3FixtureK230AcquisitionProfile,
    accepted_revision: str,
    requester_key_id: str,
) -> Nano3FixtureK230AcquisitionTicket:
    if type(value) is not Nano3FixtureK230AcquisitionTicket:
        raise Nano3FixtureK230SessionError("exact K230 acquisition ticket is required")
    if value.schema != NANO3_FIXTURE_K230_ACQUISITION_TICKET_SCHEMA:
        raise Nano3FixtureK230SessionError("K230 acquisition ticket schema mismatch")
    if value.profile_sha256 != nano3_fixture_k230_acquisition_profile_sha256(profile):
        raise Nano3FixtureK230SessionError(
            "acquisition ticket differs from the exact deployment profile"
        )
    if type(value.session) is not Nano3FirstUsbSession:
        raise Nano3FixtureK230SessionError("acquisition session facts are not exact")
    if type(value.bindings) is not Nano3FirstUsbReleaseBindings:
        raise Nano3FixtureK230SessionError("acquisition release bindings are not exact")
    if type(value.counter) is not Nano3FirstUsbCounter:
        raise Nano3FixtureK230SessionError("acquisition counter facts are not exact")
    _sha256(
        value.global_consumption_receipt_sha256,
        "acquisition global-consumption receipt SHA-256",
    )
    issued_at = _clock_value(value.issued_at_utc, "acquisition ticket issue time")
    expires_at = _clock_value(value.expires_at_utc, "acquisition ticket expiry time")
    if not 0 < expires_at - issued_at <= NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_TTL_S:
        raise Nano3FixtureK230SessionError(
            "acquisition ticket lifetime is outside its strict bound"
        )
    if value.requester_key_id != requester_key_id:
        raise Nano3FixtureK230SessionError(
            "acquisition ticket requester differs from the pinned requester"
        )
    try:
        build_nano3_fixture_first_usb_observation(
            _expected_bindings(
                profile=profile,
                ticket=value,
                fingerprint=_synthetic_fingerprint(accepted_revision),
                timing=Nano3FirstUsbTiming(1, 1, 2),
            )
        )
    except Nano3FixtureFirstUsbError as exc:
        raise Nano3FixtureK230SessionError(f"acquisition ticket is invalid: {exc}") from exc
    return value


def _first_usb_fingerprint(
    value: K230FingerprintResult,
) -> Nano3FirstUsbFingerprintProjection:
    if type(value) is not K230FingerprintResult:
        raise Nano3FixtureK230SessionError("first-USB fingerprint returned the wrong result type")
    if type(value.accepted_revision) is not str or type(value.windows) is not tuple:
        raise Nano3FixtureK230SessionError(
            "first-USB fingerprint is not one exact accepted immutable result"
        )
    windows = []
    for index, item in enumerate(value.windows):
        if type(item) is not dict or set(item) != {"name", "offset", "size", "sha256"}:
            raise Nano3FixtureK230SessionError(
                f"first-USB fingerprint window {index} has an invalid exact shape"
            )
        windows.append(
            Nano3FirstUsbFingerprintWindow(
                name=item["name"],
                offset=item["offset"],
                size=item["size"],
                sha256=item["sha256"],
            )
        )
    projection = Nano3FirstUsbFingerprintProjection(
        schema=FINGERPRINT_SCHEMA,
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
        windows=tuple(windows),
    )
    if compute_k230_fingerprint_projection_sha256(projection) != value.fingerprint_sha256:
        raise Nano3FixtureK230SessionError(
            "first-USB fingerprint digest differs from its exact projection"
        )
    return projection


class Nano3FixtureK230SessionAcquirer:
    """Consume one BootROM handle and register one private fixture session."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureK230AcquisitionProfile,
        agent: Nano3FixtureAgent,
        boundary_adapter: Nano3FixtureEraseBoundaryAdapter,
        bootrom_transport: K230Kburn,
        signer: Nano3FixtureK230FirstUsbSigner,
        clock: Nano3FixtureK230Clock,
    ):
        if type(agent) is not Nano3FixtureAgent:
            raise Nano3FixtureK230SessionError("exact fixture agent is required")
        if type(boundary_adapter) is not Nano3FixtureEraseBoundaryAdapter:
            raise Nano3FixtureK230SessionError("exact boundary adapter is required")
        self._profile = _validate_profile(
            profile,
            agent=agent,
            boundary_adapter=boundary_adapter,
        )
        if type(bootrom_transport) is not K230Kburn:
            raise Nano3FixtureK230SessionError(
                "acquisition requires one exact held K230 BootROM transport"
            )
        if not callable(signer) or not callable(clock):
            raise Nano3FixtureK230SessionError(
                "acquisition requires pinned signer and clock adapters"
            )
        self._agent = agent
        self._boundary_adapter = boundary_adapter
        self._bootrom_transport = bootrom_transport
        self._signer = signer
        self._clock = clock
        self._requester_key_id = agent.endpoint_profile.requester_key_id
        self._requester_public_key = agent.endpoint_profile.requester_public_key
        self._lock = threading.Lock()
        self._consumed = False
        self._require_transport_topology(
            bootrom_transport,
            require_unique_selection=True,
        )

    @property
    def profile(self) -> Nano3FixtureK230AcquisitionProfile:
        return self._profile

    @property
    def signer(self) -> Nano3FixtureK230FirstUsbSigner:
        """Return the exact fixture signer pinned into this one-shot acquirer."""

        return self._signer

    @property
    def clock(self) -> Nano3FixtureK230Clock:
        """Return the exact clock adapter pinned into this one-shot acquirer."""

        return self._clock

    @property
    def consumed(self) -> bool:
        with self._lock:
            return self._consumed

    def _claim_once(self) -> None:
        with self._lock:
            if self._consumed:
                raise Nano3FixtureK230SessionError(
                    "fixture K230 acquisition transport was already consumed"
                )
            self._consumed = True

    def _require_available(self) -> None:
        with self._lock:
            if self._consumed:
                raise Nano3FixtureK230SessionError(
                    "fixture K230 acquisition transport was already consumed"
                )

    def _read_clock(self, context: str) -> int:
        try:
            value = self._clock()
        except Exception as exc:
            raise Nano3FixtureK230SessionError(f"{context} clock read failed: {exc}") from exc
        return _clock_value(value, context)

    def _require_transport_topology(
        self,
        transport: K230Kburn,
        *,
        require_unique_selection: bool = False,
    ) -> K230UsbTopology:
        try:
            topology = (
                transport.require_unique_usb_selection()
                if require_unique_selection
                else transport.require_usb_topology()
            )
        except K230Error as exc:
            raise Nano3FixtureK230SessionError(
                f"acquisition transport lacks stable USB topology: {exc}"
            ) from exc
        if (
            topology.bus != self._profile.usb_bus
            or topology.port_numbers != self._profile.usb_port_numbers
        ):
            raise Nano3FixtureK230SessionError(
                "acquisition transport differs from the pinned physical USB path"
            )
        if type(transport.ep_in) is not int or type(transport.ep_out) is not int:
            raise Nano3FixtureK230SessionError("acquisition transport is not open")
        return topology

    def acquire(
        self,
        *,
        ticket: Nano3FixtureK230AcquisitionTicket,
        ticket_signature: bytes,
        loader: bytes,
    ) -> Nano3FixtureK230AcquiredSession:
        self._require_available()
        ticket = _validate_ticket(
            ticket,
            profile=self._profile,
            accepted_revision=self._boundary_adapter.profile.accepted_stock_revision,
            requester_key_id=self._requester_key_id,
        )
        ticket_bytes = canonical_nano3_fixture_k230_acquisition_ticket_bytes(ticket)
        if type(ticket_signature) is not bytes or len(ticket_signature) != 64:
            raise Nano3FixtureK230SessionError(
                "acquisition ticket signature must be exactly 64 immutable bytes"
            )
        try:
            Ed25519PublicKey.from_public_bytes(self._requester_public_key).verify(
                ticket_signature,
                ticket_bytes,
            )
        except (InvalidSignature, ValueError) as exc:
            raise Nano3FixtureK230SessionError(
                "acquisition ticket requester signature is invalid"
            ) from exc
        if type(loader) is not bytes:
            raise Nano3FixtureK230SessionError("acquisition loader must be immutable bytes")
        loader_sha256 = hashlib.sha256(loader).hexdigest()
        if loader_sha256 != self._profile.loader_sha256:
            raise Nano3FixtureK230SessionError(
                "acquisition loader bytes differ from the deployment pin"
            )
        issued_at = self._read_clock("first-USB issue time")
        if not ticket.issued_at_utc <= issued_at < ticket.expires_at_utc:
            raise Nano3FixtureK230SessionError(
                "acquisition ticket is not live at the pre-contact clock"
            )
        self._claim_once()
        expected_topology = self._require_transport_topology(
            self._bootrom_transport,
            require_unique_selection=True,
        )
        try:
            mode = self._bootrom_transport.detect_mode()
        except K230Error as exc:
            raise Nano3FixtureK230SessionError(
                f"initial K230 BootROM observation failed: {exc}"
            ) from exc
        if mode != DEV_BROM:
            raise Nano3FixtureK230SessionError(
                "acquisition requires a freshly observed BootROM device"
            )

        initial_device = self._bootrom_transport.dev
        try:
            self._bootrom_transport.upload_loader(loader)
            fresh = self._bootrom_transport.wait_for_reenum(
                timeout_s=NANO3_FIXTURE_K230_REENUMERATION_TIMEOUT_SECONDS,
                poll_s=NANO3_FIXTURE_K230_REENUMERATION_POLL_SECONDS,
                expected_topology=expected_topology,
                require_unique=True,
            )
        except K230Error as exc:
            raise Nano3FixtureK230SessionError(
                f"pinned loader upload/re-enumeration failed: {exc}"
            ) from exc
        if (
            type(fresh) is not K230Kburn
            or fresh is self._bootrom_transport
            or fresh.dev is initial_device
        ):
            raise Nano3FixtureK230SessionError(
                "loader re-enumeration did not return one fresh exact K230 transport"
            )
        self._require_transport_topology(fresh)
        try:
            if fresh.detect_mode() != DEV_UBOOT:
                raise Nano3FixtureK230SessionError("re-enumerated K230 is not in loader mode")
            fingerprint_result = fingerprint_device(
                fresh,
                NANO3_FIXTURE_K230_EXECUTOR_MODEL,
            )
        except (K230Error, K230FingerprintError) as exc:
            raise Nano3FixtureK230SessionError(
                f"fresh first-USB Nano 3 fingerprint failed: {exc}"
            ) from exc
        fingerprint = _first_usb_fingerprint(fingerprint_result)
        if fingerprint.accepted_revision != self._boundary_adapter.profile.accepted_stock_revision:
            raise Nano3FixtureK230SessionError(
                "fresh first-USB stock revision differs from the boundary pin"
            )
        try:
            live_fingerprint_bytes = canonical_nano3_fixture_k230_live_fingerprint_bytes(
                fingerprint_result
            )
        except Nano3FixtureK230ExecutorError as exc:
            raise Nano3FixtureK230SessionError(
                f"fresh first-USB live fingerprint projection failed: {exc}"
            ) from exc
        observed_at = self._read_clock("first-USB observed time")
        expires_at = issued_at + MAX_NANO3_FIXTURE_FIRST_USB_TTL_S
        if not issued_at <= observed_at < expires_at:
            raise Nano3FixtureK230SessionError(
                "first-USB acquisition exceeded its strict 30-second lifetime"
            )
        expected = _expected_bindings(
            profile=self._profile,
            ticket=ticket,
            fingerprint=fingerprint,
            timing=Nano3FirstUsbTiming(
                issued_at_utc=issued_at,
                observed_at_utc=observed_at,
                expires_at_utc=expires_at,
            ),
        )
        try:
            record_bytes = build_nano3_fixture_first_usb_observation(expected)
            signature = self._signer(record_bytes)
        except Nano3FixtureFirstUsbError as exc:
            raise Nano3FixtureK230SessionError(
                f"first-USB observation construction failed: {exc}"
            ) from exc
        except Exception as exc:
            raise Nano3FixtureK230SessionError(f"first-USB fixture signing failed: {exc}") from exc
        verification_time = self._read_clock("first-USB verification time")
        if not observed_at <= verification_time < expires_at:
            raise Nano3FixtureK230SessionError(
                "first-USB self-verification time is outside the live record"
            )
        try:
            first_usb_facts = verify_nano3_fixture_first_usb_observation(
                record_bytes=record_bytes,
                signature=signature,
                fixture_public_key=self._profile.fixture_public_key,
                expected_bindings=expected,
                verification_time_utc=verification_time,
            )
        except Nano3FixtureFirstUsbError as exc:
            raise Nano3FixtureK230SessionError(
                f"signed first-USB observation failed self-verification: {exc}"
            ) from exc

        held_facts = Nano3FixtureHeldSessionFacts(
            session_id=ticket.session.session_id,
            host_challenge=ticket.session.host_challenge,
            fixture_asset_id=self._profile.fixture.fixture_id,
            controller_firmware_sha256=(self._profile.fixture.controller_firmware_sha256),
            loader_sha256=loader_sha256,
            global_consumption_receipt_sha256=(ticket.global_consumption_receipt_sha256),
            first_usb_observation_sha256=hashlib.sha256(record_bytes).hexdigest(),
            live_fingerprint_sha256=hashlib.sha256(live_fingerprint_bytes).hexdigest(),
        )
        try:
            executor = Nano3FixtureK230Executor(
                profile=Nano3FixtureK230ExecutorProfile(
                    schema=NANO3_FIXTURE_K230_EXECUTOR_PROFILE_SCHEMA,
                    usb_bus=self._profile.usb_bus,
                    usb_port_numbers=self._profile.usb_port_numbers,
                    loader_sha256=self._profile.loader_sha256,
                ),
                transport=fresh,
            )
            self._agent.hold_session(
                facts=held_facts,
                boundary_verifier=self._boundary_adapter,
                executor=executor,
            )
        except (Nano3FixtureAgentError, Nano3FixtureK230ExecutorError) as exc:
            raise Nano3FixtureK230SessionError(
                f"fresh K230 session registration failed: {exc}"
            ) from exc
        return Nano3FixtureK230AcquiredSession(
            first_usb_record_bytes=record_bytes,
            first_usb_signature=signature,
            first_usb_facts=first_usb_facts,
            held_session_facts=held_facts,
            live_fingerprint_bytes=live_fingerprint_bytes,
        )


__all__ = [
    "NANO3_FIXTURE_K230_ACQUISITION_PROFILE_SCHEMA",
    "NANO3_FIXTURE_K230_ACQUISITION_TICKET_SCHEMA",
    "NANO3_FIXTURE_K230_REENUMERATION_TIMEOUT_SECONDS",
    "NANO3_FIXTURE_K230_REENUMERATION_POLL_SECONDS",
    "NANO3_FIXTURE_K230_MAX_USB_PORT_DEPTH",
    "NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_TTL_S",
    "NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_BYTES",
    "Nano3FixtureK230SessionError",
    "Nano3FixtureK230AcquisitionProfile",
    "Nano3FixtureK230AcquisitionTicket",
    "Nano3FixtureK230AcquiredSession",
    "Nano3FixtureK230FirstUsbSigner",
    "Nano3FixtureK230Clock",
    "canonical_nano3_fixture_k230_acquisition_profile_bytes",
    "nano3_fixture_k230_acquisition_profile_sha256",
    "validate_nano3_fixture_k230_acquisition_profile",
    "canonical_nano3_fixture_k230_acquisition_ticket_bytes",
    "parse_nano3_fixture_k230_acquisition_ticket",
    "Nano3FixtureK230SessionAcquirer",
]
