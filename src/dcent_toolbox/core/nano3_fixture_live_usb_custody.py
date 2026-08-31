# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verification for Nano 3 fixture live-USB custody receipts.

The production fixture, not the ordinary flash host, must own the only USB
mutation path once Canaan's generic K230 loader is running.  This module
defines the short-lived, detached-signed record by which that fixture binds
one continuous physical topology, one session, one exact write set, and one
durable counter transition immediately before erase.

Verification is intentionally pure.  A valid receipt proves that exact bytes
were signed by the admitted fixture key; it does not independently observe a
relay, USB mux, loader, counter store, or physical cable and therefore grants
no contact, erase, write, native-TX, or energization authority by itself.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA = "dcent.nano3.fixture-live-usb-custody.v1"
NANO3_FIXTURE_LIVE_USB_CUSTODY_DOMAIN = NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA
NANO3_FIXTURE_LIVE_USB_CUSTODY_ROLE = "fixture-live-usb-custody"
NANO3_FIXTURE_LIVE_USB_CUSTODY_PURPOSE = "exclusive-one-shot-pre-erase-usb-custody"
NANO3_FIXTURE_LIVE_USB_CUSTODY_SCOPE = "fixture-attested-exclusive-usb-custody-only"
NANO3_FIXTURE_LIVE_USB_CUSTODY_TOPOLOGY = (
    "fixture-dual-series-contactors-usbc-pd-nano3-v1"
)
NANO3_FIXTURE_LIVE_USB_CUSTODY_PLAN = (
    "nano3-protected-rootfs-recovery-b-then-active-a-v1"
)
NANO3_FIXTURE_LIVE_USB_CUSTODY_LATCH_STATE = (
    "armed-exactly-once-before-first-erase"
)
NANO3_FIXTURE_LIVE_USB_CUSTODY_VID = 0x29F1
NANO3_FIXTURE_LIVE_USB_CUSTODY_PID = 0x0230
NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_RECORD_BYTES = 64 * 1024
NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_JSON_DEPTH = 12
NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_TTL_SECONDS = 5
NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_AGE_SECONDS = 2
NANO3_FIXTURE_LIVE_USB_CUSTODY_SIGNATURE_BYTES = 64
NANO3_FIXTURE_LIVE_USB_CUSTODY_PUBLIC_KEY_BYTES = 32
NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_COUNTER = 0x7FFF_FFFF_FFFF_FFFF

_ED25519_FIELD = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_FIELD - 2, _ED25519_FIELD)) % _ED25519_FIELD
_ED25519_SQRT_M1 = pow(2, (_ED25519_FIELD - 1) // 4, _ED25519_FIELD)
_ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493
_PLACEHOLDERS = frozenset(
    {
        "candidate",
        "changeme",
        "dummy",
        "example",
        "pending",
        "placeholder",
        "sample",
        "tbd",
        "unknown",
        "unverified",
    }
)


class Nano3FixtureLiveUsbCustodyError(RuntimeError):
    """A live-USB custody receipt failed closed without device contact."""


@dataclass(frozen=True)
class Nano3LiveUsbCustodyTrust:
    profile_id: str
    revision: str
    profile_sha256: str


@dataclass(frozen=True)
class Nano3LiveUsbCustodyFixture:
    fixture_id: str
    station_id: str
    controller_id: str
    controller_firmware_sha256: str
    fixture_key_id: str


@dataclass(frozen=True)
class Nano3LiveUsbCustodySession:
    session_id: str
    campaign_id: str
    host_challenge: str
    operation_nonce: str


@dataclass(frozen=True)
class Nano3LiveUsbCustodyTopology:
    topology: str
    vid: int
    pid: int
    bus: int
    port_numbers: Tuple[int, ...]
    physical_path_sha256: str
    loader_sha256: str
    bootrom_observed_before_loader: bool
    loader_uploaded_by_fixture: bool
    host_direct_usb_path_blocked: bool
    fixture_proxy_exclusive: bool
    downstream_reenumeration_continuous: bool


@dataclass(frozen=True)
class Nano3LiveUsbCustodyBindings:
    plan_profile: str
    write_set_sha256: str
    candidate_image_sha256: str
    rollback_image_sha256: str
    recovery_set_binding_sha256: str
    release_manifest_sha256: str
    deployment_permit_sha256: str
    global_consumption_receipt_sha256: str
    first_usb_observation_sha256: str
    live_fingerprint_sha256: str
    fresh_safety_acquisition_sha256: str


@dataclass(frozen=True)
class Nano3LiveUsbCustodyCounter:
    counter_domain: str
    predecessor_counter: int
    custody_counter: int
    durable_log_committed: bool


@dataclass(frozen=True)
class Nano3LiveUsbCustodyLatch:
    state: str
    latch_token_sha256: str
    mutation_latch_armed: bool
    first_erase_observed: bool


@dataclass(frozen=True)
class Nano3LiveUsbCustodyTiming:
    issued_at_utc: int
    observed_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3LiveUsbCustodySigner:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3FixtureLiveUsbCustody:
    schema: str
    receipt_id: str
    trust: Nano3LiveUsbCustodyTrust
    fixture: Nano3LiveUsbCustodyFixture
    session: Nano3LiveUsbCustodySession
    usb: Nano3LiveUsbCustodyTopology
    bindings: Nano3LiveUsbCustodyBindings
    counter: Nano3LiveUsbCustodyCounter
    latch: Nano3LiveUsbCustodyLatch
    timing: Nano3LiveUsbCustodyTiming
    signer: Nano3LiveUsbCustodySigner


@dataclass(frozen=True)
class Nano3FixtureLiveUsbCustodyExpectedBindings:
    receipt_id: str
    trust: Nano3LiveUsbCustodyTrust
    fixture: Nano3LiveUsbCustodyFixture
    session: Nano3LiveUsbCustodySession
    usb: Nano3LiveUsbCustodyTopology
    bindings: Nano3LiveUsbCustodyBindings
    counter: Nano3LiveUsbCustodyCounter
    latch: Nano3LiveUsbCustodyLatch
    timing: Nano3LiveUsbCustodyTiming


@dataclass(frozen=True)
class Nano3FixtureLiveUsbCustodyVerification:
    receipt: Nano3FixtureLiveUsbCustody
    receipt_sha256: str
    fixture_public_key_sha256: str
    verification_time_utc: int
    signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    durable_counter_transition_attested: bool = field(default=True, init=False)
    exclusive_usb_custody_attested: bool = field(default=True, init=False)
    one_shot_latch_armed_attested: bool = field(default=True, init=False)
    physical_usb_custody_proven: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    authorizes_native_tx: bool = field(default=False, init=False)
    authorizes_energization: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    verification_scope: str = field(
        default=NANO3_FIXTURE_LIVE_USB_CUSTODY_SCOPE, init=False
    )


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
        raise Nano3FixtureLiveUsbCustodyError(
            f"{context} cannot be canonically serialized: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def canonical_nano3_fixture_live_usb_custody_bytes(
    value: Mapping[str, object],
) -> bytes:
    """Return deterministic ASCII JSON for one custody receipt mapping."""

    return _canonical(value, "live-USB custody receipt")


def _duplicate_rejector(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureLiveUsbCustodyError(
                f"live-USB custody receipt repeats JSON key {key!r}"
            )
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3FixtureLiveUsbCustodyError(
        f"live-USB custody receipt contains non-integer number {value!r}"
    )


def _depth_guard(raw: bytes) -> None:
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
            if depth > NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_JSON_DEPTH:
                raise Nano3FixtureLiveUsbCustodyError(
                    "live-USB custody receipt nesting is excessive"
                )
        elif byte in (0x7D, 0x5D):
            depth -= 1


def _object(value: object, context: str) -> Dict[str, object]:
    if type(value) is not dict:
        raise Nano3FixtureLiveUsbCustodyError(f"{context} must be an exact object")
    return value


def _keys(value: Mapping[str, object], expected: Iterable[str], context: str) -> None:
    expected_set = set(expected)
    actual = set(value)
    if actual != expected_set:
        raise Nano3FixtureLiveUsbCustodyError(
            f"{context} keys mismatch: missing={sorted(expected_set - actual)}, "
            f"unknown={sorted(actual - expected_set)}"
        )


def _token(value: object, context: str, maximum: int = 128) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= maximum
        or value != value.strip()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or any(marker in value.lower() for marker in _PLACEHOLDERS)
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            f"{context} must be bounded printable non-placeholder ASCII"
        )
    return value


def _sha(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            f"{context} must be nonzero lowercase SHA-256 hex"
        )
    return value


def _uuid(value: object, context: str) -> str:
    text = _token(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3FixtureLiveUsbCustodyError(
            f"{context} must be a canonical UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != text:
        raise Nano3FixtureLiveUsbCustodyError(
            f"{context} must be a nonzero lowercase canonical UUID"
        )
    return text


def _integer(value: object, context: str, minimum: int = 1, maximum: int | None = None) -> int:
    upper = NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_COUNTER if maximum is None else maximum
    if type(value) is not int or not minimum <= value <= upper:
        raise Nano3FixtureLiveUsbCustodyError(
            f"{context} must be an integer in {minimum}..{upper}"
        )
    return value


def _true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3FixtureLiveUsbCustodyError(f"{context} must be exactly true")
    return True


def _false(value: object, context: str) -> bool:
    if value is not False:
        raise Nano3FixtureLiveUsbCustodyError(f"{context} must be exactly false")
    return False


def _key_id(value: object, context: str) -> str:
    result = _token(value, context, 80)
    prefix = "ed25519-sha256:"
    if not result.startswith(prefix):
        raise Nano3FixtureLiveUsbCustodyError(
            f"{context} must be an Ed25519 SHA-256 key ID"
        )
    _sha(result[len(prefix) :], context)
    return result


def _parse_trust(value: object) -> Nano3LiveUsbCustodyTrust:
    item = _object(value, "trust")
    _keys(item, ("profile_id", "revision", "profile_sha256"), "trust")
    return Nano3LiveUsbCustodyTrust(
        profile_id=_token(item["profile_id"], "trust.profile_id"),
        revision=_token(item["revision"], "trust.revision"),
        profile_sha256=_sha(item["profile_sha256"], "trust.profile_sha256"),
    )


def _parse_fixture(value: object) -> Nano3LiveUsbCustodyFixture:
    item = _object(value, "fixture")
    _keys(
        item,
        (
            "fixture_id",
            "station_id",
            "controller_id",
            "controller_firmware_sha256",
            "fixture_key_id",
        ),
        "fixture",
    )
    return Nano3LiveUsbCustodyFixture(
        fixture_id=_token(item["fixture_id"], "fixture.fixture_id"),
        station_id=_token(item["station_id"], "fixture.station_id"),
        controller_id=_token(item["controller_id"], "fixture.controller_id"),
        controller_firmware_sha256=_sha(
            item["controller_firmware_sha256"], "fixture.controller_firmware_sha256"
        ),
        fixture_key_id=_key_id(item["fixture_key_id"], "fixture.fixture_key_id"),
    )


def _parse_session(value: object) -> Nano3LiveUsbCustodySession:
    item = _object(value, "session")
    _keys(
        item,
        ("session_id", "campaign_id", "host_challenge", "operation_nonce"),
        "session",
    )
    return Nano3LiveUsbCustodySession(
        session_id=_uuid(item["session_id"], "session.session_id"),
        campaign_id=_uuid(item["campaign_id"], "session.campaign_id"),
        host_challenge=_sha(item["host_challenge"], "session.host_challenge"),
        operation_nonce=_sha(item["operation_nonce"], "session.operation_nonce"),
    )


def _parse_usb(value: object) -> Nano3LiveUsbCustodyTopology:
    item = _object(value, "usb")
    _keys(item, tuple(Nano3LiveUsbCustodyTopology.__dataclass_fields__), "usb")
    raw_ports = item["port_numbers"]
    if (
        type(raw_ports) is not list
        or not 1 <= len(raw_ports) <= 8
        or any(type(port) is not int or not 1 <= port <= 255 for port in raw_ports)
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            "usb.port_numbers must be a bounded positive integer path"
        )
    result = Nano3LiveUsbCustodyTopology(
        topology=_token(item["topology"], "usb.topology"),
        vid=_integer(item["vid"], "usb.vid", 1, 0xFFFF),
        pid=_integer(item["pid"], "usb.pid", 1, 0xFFFF),
        bus=_integer(item["bus"], "usb.bus", 1, 255),
        port_numbers=tuple(raw_ports),
        physical_path_sha256=_sha(item["physical_path_sha256"], "usb.physical_path_sha256"),
        loader_sha256=_sha(item["loader_sha256"], "usb.loader_sha256"),
        bootrom_observed_before_loader=_true(
            item["bootrom_observed_before_loader"], "usb.bootrom_observed_before_loader"
        ),
        loader_uploaded_by_fixture=_true(
            item["loader_uploaded_by_fixture"], "usb.loader_uploaded_by_fixture"
        ),
        host_direct_usb_path_blocked=_true(
            item["host_direct_usb_path_blocked"], "usb.host_direct_usb_path_blocked"
        ),
        fixture_proxy_exclusive=_true(
            item["fixture_proxy_exclusive"], "usb.fixture_proxy_exclusive"
        ),
        downstream_reenumeration_continuous=_true(
            item["downstream_reenumeration_continuous"],
            "usb.downstream_reenumeration_continuous",
        ),
    )
    if (
        result.topology != NANO3_FIXTURE_LIVE_USB_CUSTODY_TOPOLOGY
        or result.vid != NANO3_FIXTURE_LIVE_USB_CUSTODY_VID
        or result.pid != NANO3_FIXTURE_LIVE_USB_CUSTODY_PID
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            "usb topology or K230 VID/PID differs from the exact Nano 3 custody contract"
        )
    return result


def _parse_bindings(value: object) -> Nano3LiveUsbCustodyBindings:
    item = _object(value, "bindings")
    _keys(item, tuple(Nano3LiveUsbCustodyBindings.__dataclass_fields__), "bindings")
    result = Nano3LiveUsbCustodyBindings(
        plan_profile=_token(item["plan_profile"], "bindings.plan_profile"),
        **{
            name: _sha(item[name], f"bindings.{name}")
            for name in Nano3LiveUsbCustodyBindings.__dataclass_fields__
            if name != "plan_profile"
        },
    )
    if result.plan_profile != NANO3_FIXTURE_LIVE_USB_CUSTODY_PLAN:
        raise Nano3FixtureLiveUsbCustodyError(
            "bindings.plan_profile is not the recovery-B-then-active-A contract"
        )
    digest_values = tuple(
        getattr(result, name)
        for name in Nano3LiveUsbCustodyBindings.__dataclass_fields__
        if name != "plan_profile"
    )
    if len(digest_values) != len(set(digest_values)):
        raise Nano3FixtureLiveUsbCustodyError(
            "bindings digest roles must not alias one another"
        )
    return result


def _parse_counter(value: object) -> Nano3LiveUsbCustodyCounter:
    item = _object(value, "counter")
    _keys(item, tuple(Nano3LiveUsbCustodyCounter.__dataclass_fields__), "counter")
    predecessor = _integer(item["predecessor_counter"], "counter.predecessor_counter")
    custody = _integer(item["custody_counter"], "counter.custody_counter")
    if custody != predecessor + 1:
        raise Nano3FixtureLiveUsbCustodyError(
            "counter.custody_counter must advance the predecessor by exactly one"
        )
    return Nano3LiveUsbCustodyCounter(
        counter_domain=_token(item["counter_domain"], "counter.counter_domain"),
        predecessor_counter=predecessor,
        custody_counter=custody,
        durable_log_committed=_true(
            item["durable_log_committed"], "counter.durable_log_committed"
        ),
    )


def _parse_latch(value: object) -> Nano3LiveUsbCustodyLatch:
    item = _object(value, "latch")
    _keys(item, tuple(Nano3LiveUsbCustodyLatch.__dataclass_fields__), "latch")
    result = Nano3LiveUsbCustodyLatch(
        state=_token(item["state"], "latch.state"),
        latch_token_sha256=_sha(item["latch_token_sha256"], "latch.latch_token_sha256"),
        mutation_latch_armed=_true(
            item["mutation_latch_armed"], "latch.mutation_latch_armed"
        ),
        first_erase_observed=_false(
            item["first_erase_observed"], "latch.first_erase_observed"
        ),
    )
    if result.state != NANO3_FIXTURE_LIVE_USB_CUSTODY_LATCH_STATE:
        raise Nano3FixtureLiveUsbCustodyError("latch.state is not the pre-erase one-shot state")
    return result


def _parse_timing(value: object) -> Nano3LiveUsbCustodyTiming:
    item = _object(value, "timing")
    _keys(item, tuple(Nano3LiveUsbCustodyTiming.__dataclass_fields__), "timing")
    result = Nano3LiveUsbCustodyTiming(
        issued_at_utc=_integer(item["issued_at_utc"], "timing.issued_at_utc"),
        observed_at_utc=_integer(item["observed_at_utc"], "timing.observed_at_utc"),
        expires_at_utc=_integer(item["expires_at_utc"], "timing.expires_at_utc"),
    )
    if not (
        result.issued_at_utc <= result.observed_at_utc < result.expires_at_utc
        and result.expires_at_utc - result.issued_at_utc
        <= NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_TTL_SECONDS
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            "timing must be ordered within the five-second custody TTL"
        )
    return result


def _parse_signer(value: object) -> Nano3LiveUsbCustodySigner:
    item = _object(value, "signer")
    _keys(item, tuple(Nano3LiveUsbCustodySigner.__dataclass_fields__), "signer")
    result = Nano3LiveUsbCustodySigner(
        algorithm=_token(item["algorithm"], "signer.algorithm"),
        key_id=_key_id(item["key_id"], "signer.key_id"),
        detached=_true(item["detached"], "signer.detached"),
        role=_token(item["role"], "signer.role"),
        purpose=_token(item["purpose"], "signer.purpose"),
    )
    if (
        result.algorithm != "ed25519"
        or result.role != NANO3_FIXTURE_LIVE_USB_CUSTODY_ROLE
        or result.purpose != NANO3_FIXTURE_LIVE_USB_CUSTODY_PURPOSE
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            "signer is not the exact detached live-USB custody role"
        )
    return result


def compute_nano3_fixture_live_usb_latch_token_sha256(
    *,
    trust: Nano3LiveUsbCustodyTrust,
    fixture: Nano3LiveUsbCustodyFixture,
    session: Nano3LiveUsbCustodySession,
    usb: Nano3LiveUsbCustodyTopology,
    bindings: Nano3LiveUsbCustodyBindings,
    counter: Nano3LiveUsbCustodyCounter,
    timing: Nano3LiveUsbCustodyTiming,
) -> str:
    """Derive the one-shot latch token from every pre-erase custody fact."""

    for value, expected_type, context in (
        (trust, Nano3LiveUsbCustodyTrust, "trust"),
        (fixture, Nano3LiveUsbCustodyFixture, "fixture"),
        (session, Nano3LiveUsbCustodySession, "session"),
        (usb, Nano3LiveUsbCustodyTopology, "usb"),
        (bindings, Nano3LiveUsbCustodyBindings, "bindings"),
        (counter, Nano3LiveUsbCustodyCounter, "counter"),
        (timing, Nano3LiveUsbCustodyTiming, "timing"),
    ):
        if type(value) is not expected_type:
            raise Nano3FixtureLiveUsbCustodyError(
                f"latch-token {context} must use its exact typed class"
            )
    preimage = {
        "domain": NANO3_FIXTURE_LIVE_USB_CUSTODY_DOMAIN,
        "purpose": NANO3_FIXTURE_LIVE_USB_CUSTODY_PURPOSE,
        "trust": asdict(trust),
        "fixture": asdict(fixture),
        "session": asdict(session),
        "usb": asdict(usb),
        "bindings": asdict(bindings),
        "counter": asdict(counter),
        "timing": asdict(timing),
    }
    return hashlib.sha256(_canonical(preimage, "live-USB latch token")).hexdigest()


def parse_nano3_fixture_live_usb_custody(
    record_bytes: bytes,
) -> Nano3FixtureLiveUsbCustody:
    """Parse exact canonical custody bytes without performing cryptography."""

    if type(record_bytes) is not bytes or not (
        0 < len(record_bytes) <= NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_RECORD_BYTES
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            "live-USB custody receipt must be bounded immutable bytes"
        )
    _depth_guard(record_bytes)
    try:
        decoded = record_bytes.decode("ascii")
        root = json.loads(
            decoded,
            object_pairs_hook=_duplicate_rejector,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3FixtureLiveUsbCustodyError:
        raise
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3FixtureLiveUsbCustodyError(
            f"cannot parse live-USB custody receipt: {exc}"
        ) from exc
    root = _object(root, "root")
    _keys(
        root,
        (
            "schema",
            "receipt_id",
            "trust",
            "fixture",
            "session",
            "usb",
            "bindings",
            "counter",
            "latch",
            "timing",
            "signer",
        ),
        "root",
    )
    if canonical_nano3_fixture_live_usb_custody_bytes(root) != record_bytes:
        raise Nano3FixtureLiveUsbCustodyError(
            "live-USB custody receipt is not canonical deterministic ASCII JSON"
        )
    if root["schema"] != NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA:
        raise Nano3FixtureLiveUsbCustodyError(
            f"unsupported live-USB custody schema {root['schema']!r}"
        )
    trust = _parse_trust(root["trust"])
    fixture = _parse_fixture(root["fixture"])
    session = _parse_session(root["session"])
    usb = _parse_usb(root["usb"])
    bindings = _parse_bindings(root["bindings"])
    counter = _parse_counter(root["counter"])
    latch = _parse_latch(root["latch"])
    timing = _parse_timing(root["timing"])
    signer = _parse_signer(root["signer"])
    if fixture.fixture_key_id != signer.key_id:
        raise Nano3FixtureLiveUsbCustodyError("fixture and signer key IDs differ")
    expected_latch_token = compute_nano3_fixture_live_usb_latch_token_sha256(
        trust=trust,
        fixture=fixture,
        session=session,
        usb=usb,
        bindings=bindings,
        counter=counter,
        timing=timing,
    )
    if latch.latch_token_sha256 != expected_latch_token:
        raise Nano3FixtureLiveUsbCustodyError(
            "latch token does not bind the exact custody pre-erase facts"
        )
    return Nano3FixtureLiveUsbCustody(
        schema=NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA,
        receipt_id=_uuid(root["receipt_id"], "receipt_id"),
        trust=trust,
        fixture=fixture,
        session=session,
        usb=usb,
        bindings=bindings,
        counter=counter,
        latch=latch,
        timing=timing,
        signer=signer,
    )


def _record_mapping(value: Nano3FixtureLiveUsbCustody) -> Dict[str, object]:
    result = asdict(value)
    result["usb"]["port_numbers"] = list(value.usb.port_numbers)
    return result


def build_nano3_fixture_live_usb_custody(
    *, expected_bindings: Nano3FixtureLiveUsbCustodyExpectedBindings
) -> bytes:
    """Build and reparse deterministic unsigned bytes for fixture signing."""

    if type(expected_bindings) is not Nano3FixtureLiveUsbCustodyExpectedBindings:
        raise Nano3FixtureLiveUsbCustodyError(
            "expected bindings must use the exact typed custody class"
        )
    record = Nano3FixtureLiveUsbCustody(
        schema=NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA,
        receipt_id=expected_bindings.receipt_id,
        trust=expected_bindings.trust,
        fixture=expected_bindings.fixture,
        session=expected_bindings.session,
        usb=expected_bindings.usb,
        bindings=expected_bindings.bindings,
        counter=expected_bindings.counter,
        latch=expected_bindings.latch,
        timing=expected_bindings.timing,
        signer=Nano3LiveUsbCustodySigner(
            algorithm="ed25519",
            key_id=expected_bindings.fixture.fixture_key_id,
            detached=True,
            role=NANO3_FIXTURE_LIVE_USB_CUSTODY_ROLE,
            purpose=NANO3_FIXTURE_LIVE_USB_CUSTODY_PURPOSE,
        ),
    )
    raw = canonical_nano3_fixture_live_usb_custody_bytes(_record_mapping(record))
    parse_nano3_fixture_live_usb_custody(raw)
    return raw


def _ed25519_add(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = first
    x2, y2 = second
    x_num = (x1 * y2 + y1 * x2) % _ED25519_FIELD
    y_num = (y1 * y2 + x1 * x2) % _ED25519_FIELD
    product = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_FIELD
    return (
        (x_num * pow((1 + product) % _ED25519_FIELD, _ED25519_FIELD - 2, _ED25519_FIELD))
        % _ED25519_FIELD,
        (y_num * pow((1 - product) % _ED25519_FIELD, _ED25519_FIELD - 2, _ED25519_FIELD))
        % _ED25519_FIELD,
    )


def _ed25519_multiply(scalar: int, point: Tuple[int, int]) -> Tuple[int, int]:
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed25519_add(result, addend)
        addend = _ed25519_add(addend, addend)
        scalar >>= 1
    return result


def _validate_public_key(public_key: object) -> bytes:
    if type(public_key) is not bytes or len(public_key) != (
        NANO3_FIXTURE_LIVE_USB_CUSTODY_PUBLIC_KEY_BYTES
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            "fixture public key must be exactly 32 immutable bytes"
        )
    encoded = int.from_bytes(public_key, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise Nano3FixtureLiveUsbCustodyError("fixture public key encoding is non-canonical")
    y2 = y * y % _ED25519_FIELD
    denominator = (_ED25519_D * y2 + 1) % _ED25519_FIELD
    if denominator == 0:
        raise Nano3FixtureLiveUsbCustodyError("fixture public key encoding is off-curve")
    x2 = (y2 - 1) * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD) % _ED25519_FIELD
    x = pow(x2, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x2:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x2:
        raise Nano3FixtureLiveUsbCustodyError("fixture public key encoding is off-curve")
    if x & 1 != sign:
        x = (-x) % _ED25519_FIELD
    if x == 0 and sign:
        raise Nano3FixtureLiveUsbCustodyError("fixture public key sign bit is non-canonical")
    point = (x, y)
    if _ed25519_multiply(8, point) == (0, 1):
        raise Nano3FixtureLiveUsbCustodyError("fixture public key is small-order")
    if _ed25519_multiply(_ED25519_SUBGROUP_ORDER, point) != (0, 1):
        raise Nano3FixtureLiveUsbCustodyError("fixture public key is not prime-order")
    return public_key


def _validate_signature(signature: object) -> bytes:
    if type(signature) is not bytes or len(signature) != (
        NANO3_FIXTURE_LIVE_USB_CUSTODY_SIGNATURE_BYTES
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            "custody signature must be exactly 64 immutable bytes"
        )
    if int.from_bytes(signature[32:], "little") >= _ED25519_SUBGROUP_ORDER:
        raise Nano3FixtureLiveUsbCustodyError("custody signature scalar is non-canonical")
    return signature


def verify_nano3_fixture_live_usb_custody(
    *,
    record_bytes: bytes,
    signature: bytes,
    fixture_public_key: bytes,
    expected_bindings: Nano3FixtureLiveUsbCustodyExpectedBindings,
    verification_time_utc: int,
) -> Nano3FixtureLiveUsbCustodyVerification:
    """Verify exact raw custody bytes and a detached fixture signature."""

    receipt = parse_nano3_fixture_live_usb_custody(record_bytes)
    expected_raw = build_nano3_fixture_live_usb_custody(
        expected_bindings=expected_bindings
    )
    if record_bytes != expected_raw:
        raise Nano3FixtureLiveUsbCustodyError(
            "custody receipt differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc")
    if not (
        receipt.timing.observed_at_utc <= now < receipt.timing.expires_at_utc
        and now - receipt.timing.observed_at_utc
        < NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_AGE_SECONDS
    ):
        raise Nano3FixtureLiveUsbCustodyError(
            "custody receipt is not live within the strict two-second age boundary"
        )
    key = _validate_public_key(fixture_public_key)
    detached_signature = _validate_signature(signature)
    key_sha256 = hashlib.sha256(key).hexdigest()
    derived_key_id = "ed25519-sha256:" + key_sha256
    if receipt.fixture.fixture_key_id != derived_key_id:
        raise Nano3FixtureLiveUsbCustodyError(
            "custody fixture key ID differs from the supplied public key"
        )
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(detached_signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureLiveUsbCustodyError(
            "custody detached signature is invalid"
        ) from exc
    return Nano3FixtureLiveUsbCustodyVerification(
        receipt=receipt,
        receipt_sha256=hashlib.sha256(record_bytes).hexdigest(),
        fixture_public_key_sha256=key_sha256,
        verification_time_utc=now,
    )


__all__ = [
    name
    for name in tuple(globals())
    if name.startswith("NANO3_")
    or name.startswith("Nano3")
    or name.startswith("canonical_nano3_")
    or name.startswith("build_nano3_")
    or name.startswith("parse_nano3_")
    or name.startswith("verify_nano3_")
]
