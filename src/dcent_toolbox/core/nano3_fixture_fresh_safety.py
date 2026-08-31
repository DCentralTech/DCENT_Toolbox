# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verification for Nano 3 fresh-safety acquisition records.

The measurement role signs the immediate electrical, thermal, interlock, and
watchdog snapshot.  A distinct acquisition role signs the complete envelope,
including the measurement signature and public key.  The record is designed
to occur after first-USB fingerprinting and before exclusive live-USB custody.

Verification is deliberately offline and pure.  Valid signatures prove exact
record integrity and role separation; they do not observe a contactor, EDM
input, sensor, watchdog, cable, clock, or physical Nano 3.  A valid result is
therefore structural evidence only and grants no contact or mutation authority.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_SCHEMA = (
    "dcent.nano3.fixture-fresh-safety-acquisition.v2"
)
NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_SCHEMA = (
    "dcent.nano3.fixture-fresh-safety-measurement.v2"
)
NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_ROLE = "fixture-safety-acquisition"
NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_PURPOSE = (
    "immediate-pre-custody-safety-envelope"
)
NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_ROLE = "fixture-safety-measurement"
NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_PURPOSE = (
    "independent-deenergized-interlock-snapshot"
)
NANO3_FIXTURE_FRESH_SAFETY_SCOPE = "signed-fresh-safety-facts-only"
NANO3_FIXTURE_FRESH_SAFETY_MAX_RECORD_BYTES = 64 * 1024
NANO3_FIXTURE_FRESH_SAFETY_MAX_JSON_DEPTH = 12
NANO3_FIXTURE_FRESH_SAFETY_MAX_TTL_SECONDS = 3
NANO3_FIXTURE_FRESH_SAFETY_MAX_AGE_SECONDS = 2
NANO3_FIXTURE_FRESH_SAFETY_MAX_SAMPLE_SPAN_SECONDS = 1
NANO3_FIXTURE_FRESH_SAFETY_MAX_RAIL_MV = 100
NANO3_FIXTURE_FRESH_SAFETY_MAX_CURRENT_MA = 10
NANO3_FIXTURE_FRESH_SAFETY_MAX_TEMP_MILLIC = 60_000
NANO3_FIXTURE_FRESH_SAFETY_SIGNATURE_BYTES = 64
NANO3_FIXTURE_FRESH_SAFETY_PUBLIC_KEY_BYTES = 32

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


class Nano3FixtureFreshSafetyError(RuntimeError):
    """A fresh-safety record failed closed without device contact."""


@dataclass(frozen=True)
class Nano3FreshSafetyTrust:
    profile_id: str
    revision: str
    profile_sha256: str


@dataclass(frozen=True)
class Nano3FreshSafetyFixture:
    fixture_id: str
    station_id: str
    controller_id: str
    controller_firmware_sha256: str
    measurement_key_id: str
    acquisition_key_id: str


@dataclass(frozen=True)
class Nano3FreshSafetySession:
    session_id: str
    campaign_id: str
    host_challenge: str
    operation_nonce: str


@dataclass(frozen=True)
class Nano3FreshSafetyBindings:
    first_usb_observation_sha256: str
    live_fingerprint_sha256: str
    contact_readiness_sha256: str
    cutoff_qualification_sha256: str
    threshold_acquisition_profile_sha256: str
    anti_swap_binding_sha256: str
    topology_binding_sha256: str


@dataclass(frozen=True)
class Nano3FreshSafetyIsolation:
    k1_command_open: bool
    k2_command_open: bool
    k1_edm_open: bool
    k2_edm_open: bool
    emergency_stop_healthy: bool
    fixture_watchdog_healthy: bool
    host_watchdog_healthy: bool
    usb_mutation_latch_closed: bool
    anti_swap_continuity_ok: bool


@dataclass(frozen=True)
class Nano3FreshSafetyMeasurement:
    schema: str
    measurement_id: str
    rail_mv: int
    rail_uncertainty_mv: int
    max_safe_rail_mv: int
    rail_current_ma: int
    current_uncertainty_ma: int
    max_safe_current_ma: int
    fixture_temp_millic: int
    charger_temp_millic: int
    cable_temp_millic: int
    temperature_uncertainty_millic: int
    max_safe_temp_millic: int
    edm_confirmed_at_utc: int
    sampled_at_utc: int


@dataclass(frozen=True)
class Nano3FreshSafetyMeasurementProof:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str
    public_key_hex: str
    signature_hex: str


@dataclass(frozen=True)
class Nano3FreshSafetyTiming:
    acquired_at_utc: int
    observed_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3FreshSafetySigner:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3FixtureFreshSafetyAcquisition:
    schema: str
    acquisition_id: str
    trust: Nano3FreshSafetyTrust
    fixture: Nano3FreshSafetyFixture
    session: Nano3FreshSafetySession
    bindings: Nano3FreshSafetyBindings
    isolation: Nano3FreshSafetyIsolation
    measurement: Nano3FreshSafetyMeasurement
    measurement_proof: Nano3FreshSafetyMeasurementProof
    timing: Nano3FreshSafetyTiming
    signer: Nano3FreshSafetySigner


@dataclass(frozen=True)
class Nano3FixtureFreshSafetyExpectedBindings:
    acquisition_id: str
    trust: Nano3FreshSafetyTrust
    fixture: Nano3FreshSafetyFixture
    session: Nano3FreshSafetySession
    bindings: Nano3FreshSafetyBindings
    isolation: Nano3FreshSafetyIsolation
    measurement: Nano3FreshSafetyMeasurement
    timing: Nano3FreshSafetyTiming


@dataclass(frozen=True)
class Nano3FixtureFreshSafetyVerification:
    acquisition: Nano3FixtureFreshSafetyAcquisition
    acquisition_sha256: str
    measurement_sha256: str
    acquisition_public_key_sha256: str
    measurement_public_key_sha256: str
    verification_time_utc: int
    acquisition_signature_verified: bool = field(default=True, init=False)
    measurement_signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    independent_signer_roles_verified: bool = field(default=True, init=False)
    conservative_limits_attested: bool = field(default=True, init=False)
    interlocks_open_attested: bool = field(default=True, init=False)
    physical_state_proven: bool = field(default=False, init=False)
    sensor_calibration_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    authorizes_native_tx: bool = field(default=False, init=False)
    authorizes_energization: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    verification_scope: str = field(default=NANO3_FIXTURE_FRESH_SAFETY_SCOPE, init=False)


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
        raise Nano3FixtureFreshSafetyError(
            f"{context} cannot be canonically serialized: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def canonical_nano3_fixture_fresh_safety_bytes(value: Mapping[str, object]) -> bytes:
    """Return deterministic ASCII JSON for one acquisition mapping."""

    return _canonical(value, "fresh-safety acquisition")


def canonical_nano3_fixture_fresh_safety_measurement_bytes(
    measurement: Nano3FreshSafetyMeasurement,
) -> bytes:
    """Return the exact bytes signed by the independent measurement role."""

    if type(measurement) is not Nano3FreshSafetyMeasurement:
        raise Nano3FixtureFreshSafetyError("measurement must use its exact typed class")
    return _canonical(asdict(measurement), "fresh-safety measurement")


def _duplicate_rejector(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureFreshSafetyError(
                f"fresh-safety acquisition repeats JSON key {key!r}"
            )
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3FixtureFreshSafetyError(
        f"fresh-safety acquisition contains non-integer number {value!r}"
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
            if depth > NANO3_FIXTURE_FRESH_SAFETY_MAX_JSON_DEPTH:
                raise Nano3FixtureFreshSafetyError(
                    "fresh-safety acquisition nesting is excessive"
                )
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                raise Nano3FixtureFreshSafetyError(
                    "fresh-safety acquisition delimiters are unbalanced"
                )
    if depth != 0 or in_string:
        raise Nano3FixtureFreshSafetyError(
            "fresh-safety acquisition delimiters are unbalanced"
        )


def _object(value: object, context: str) -> Dict[str, object]:
    if type(value) is not dict:
        raise Nano3FixtureFreshSafetyError(f"{context} must be an exact JSON object")
    return value


def _keys(value: Mapping[str, object], expected: Tuple[str, ...], context: str) -> None:
    if set(value) != set(expected):
        raise Nano3FixtureFreshSafetyError(f"{context} keys differ from the exact schema")


def _text(value: object, context: str, maximum: int = 128) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= maximum
        or not value.isascii()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or value.lower() in _PLACEHOLDERS
    ):
        raise Nano3FixtureFreshSafetyError(f"{context} must be bounded non-placeholder ASCII")
    return value


def _uuid(value: object, context: str) -> str:
    text = _text(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureFreshSafetyError(f"{context} must be a canonical UUID") from exc
    if str(parsed) != text or parsed.version != 4:
        raise Nano3FixtureFreshSafetyError(f"{context} must be a canonical UUIDv4")
    return text


def _sha(value: object, context: str) -> str:
    text = _text(value, context, 64)
    if len(text) != 64 or any(character not in "0123456789abcdef" for character in text):
        raise Nano3FixtureFreshSafetyError(f"{context} must be lowercase SHA-256 hex")
    return text


def _key_id(value: object, context: str) -> str:
    text = _text(value, context, 80)
    prefix = "ed25519-sha256:"
    if not text.startswith(prefix):
        raise Nano3FixtureFreshSafetyError(f"{context} must use ed25519-sha256")
    _sha(text[len(prefix) :], context)
    return text


def _hex(value: object, byte_count: int, context: str) -> str:
    text = _text(value, context, byte_count * 2)
    if len(text) != byte_count * 2 or any(
        character not in "0123456789abcdef" for character in text
    ):
        raise Nano3FixtureFreshSafetyError(f"{context} must be canonical lowercase hex")
    return text


def _integer(value: object, context: str, minimum: int = 0, maximum: int = 2**63 - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3FixtureFreshSafetyError(
            f"{context} must be an integer in [{minimum}, {maximum}]"
        )
    return value


def _true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3FixtureFreshSafetyError(f"{context} must be exactly true")
    return True


def _parse_trust(value: object) -> Nano3FreshSafetyTrust:
    item = _object(value, "trust")
    _keys(item, ("profile_id", "revision", "profile_sha256"), "trust")
    return Nano3FreshSafetyTrust(
        _text(item["profile_id"], "trust.profile_id"),
        _text(item["revision"], "trust.revision", 32),
        _sha(item["profile_sha256"], "trust.profile_sha256"),
    )


def _parse_fixture(value: object) -> Nano3FreshSafetyFixture:
    item = _object(value, "fixture")
    _keys(
        item,
        (
            "fixture_id",
            "station_id",
            "controller_id",
            "controller_firmware_sha256",
            "measurement_key_id",
            "acquisition_key_id",
        ),
        "fixture",
    )
    fixture = Nano3FreshSafetyFixture(
        _text(item["fixture_id"], "fixture.fixture_id"),
        _text(item["station_id"], "fixture.station_id"),
        _text(item["controller_id"], "fixture.controller_id"),
        _sha(item["controller_firmware_sha256"], "fixture.controller_firmware_sha256"),
        _key_id(item["measurement_key_id"], "fixture.measurement_key_id"),
        _key_id(item["acquisition_key_id"], "fixture.acquisition_key_id"),
    )
    if fixture.measurement_key_id == fixture.acquisition_key_id:
        raise Nano3FixtureFreshSafetyError(
            "measurement and acquisition keys must be distinct"
        )
    return fixture


def _parse_session(value: object) -> Nano3FreshSafetySession:
    item = _object(value, "session")
    _keys(item, ("session_id", "campaign_id", "host_challenge", "operation_nonce"), "session")
    return Nano3FreshSafetySession(
        _uuid(item["session_id"], "session.session_id"),
        _uuid(item["campaign_id"], "session.campaign_id"),
        _text(item["host_challenge"], "session.host_challenge"),
        _sha(item["operation_nonce"], "session.operation_nonce"),
    )


def _parse_bindings(value: object) -> Nano3FreshSafetyBindings:
    item = _object(value, "bindings")
    names = (
        "first_usb_observation_sha256",
        "live_fingerprint_sha256",
        "contact_readiness_sha256",
        "cutoff_qualification_sha256",
        "threshold_acquisition_profile_sha256",
        "anti_swap_binding_sha256",
        "topology_binding_sha256",
    )
    _keys(item, names, "bindings")
    return Nano3FreshSafetyBindings(
        *(_sha(item[name], f"bindings.{name}") for name in names)
    )


def _parse_isolation(value: object) -> Nano3FreshSafetyIsolation:
    item = _object(value, "isolation")
    names = (
        "k1_command_open",
        "k2_command_open",
        "k1_edm_open",
        "k2_edm_open",
        "emergency_stop_healthy",
        "fixture_watchdog_healthy",
        "host_watchdog_healthy",
        "usb_mutation_latch_closed",
        "anti_swap_continuity_ok",
    )
    _keys(item, names, "isolation")
    return Nano3FreshSafetyIsolation(
        *(_true(item[name], f"isolation.{name}") for name in names)
    )


def _parse_measurement(value: object) -> Nano3FreshSafetyMeasurement:
    item = _object(value, "measurement")
    names = tuple(Nano3FreshSafetyMeasurement.__dataclass_fields__)
    _keys(item, names, "measurement")
    if item["schema"] != NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_SCHEMA:
        raise Nano3FixtureFreshSafetyError("unsupported fresh-safety measurement schema")
    measurement = Nano3FreshSafetyMeasurement(
        schema=NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_SCHEMA,
        measurement_id=_uuid(item["measurement_id"], "measurement.measurement_id"),
        rail_mv=_integer(item["rail_mv"], "measurement.rail_mv"),
        rail_uncertainty_mv=_integer(
            item["rail_uncertainty_mv"], "measurement.rail_uncertainty_mv"
        ),
        max_safe_rail_mv=_integer(
            item["max_safe_rail_mv"], "measurement.max_safe_rail_mv"
        ),
        rail_current_ma=_integer(item["rail_current_ma"], "measurement.rail_current_ma"),
        current_uncertainty_ma=_integer(
            item["current_uncertainty_ma"], "measurement.current_uncertainty_ma"
        ),
        max_safe_current_ma=_integer(
            item["max_safe_current_ma"], "measurement.max_safe_current_ma"
        ),
        fixture_temp_millic=_integer(
            item["fixture_temp_millic"], "measurement.fixture_temp_millic", -40_000
        ),
        charger_temp_millic=_integer(
            item["charger_temp_millic"], "measurement.charger_temp_millic", -40_000
        ),
        cable_temp_millic=_integer(
            item["cable_temp_millic"], "measurement.cable_temp_millic", -40_000
        ),
        temperature_uncertainty_millic=_integer(
            item["temperature_uncertainty_millic"],
            "measurement.temperature_uncertainty_millic",
        ),
        max_safe_temp_millic=_integer(
            item["max_safe_temp_millic"], "measurement.max_safe_temp_millic"
        ),
        edm_confirmed_at_utc=_integer(
            item["edm_confirmed_at_utc"], "measurement.edm_confirmed_at_utc", 1
        ),
        sampled_at_utc=_integer(item["sampled_at_utc"], "measurement.sampled_at_utc", 1),
    )
    if (
        measurement.max_safe_rail_mv != NANO3_FIXTURE_FRESH_SAFETY_MAX_RAIL_MV
        or measurement.max_safe_current_ma != NANO3_FIXTURE_FRESH_SAFETY_MAX_CURRENT_MA
        or measurement.max_safe_temp_millic != NANO3_FIXTURE_FRESH_SAFETY_MAX_TEMP_MILLIC
    ):
        raise Nano3FixtureFreshSafetyError("measurement safety limits differ from policy")
    if measurement.rail_mv + measurement.rail_uncertainty_mv > measurement.max_safe_rail_mv:
        raise Nano3FixtureFreshSafetyError("conservative rail upper bound exceeds policy")
    if (
        measurement.rail_current_ma + measurement.current_uncertainty_ma
        > measurement.max_safe_current_ma
    ):
        raise Nano3FixtureFreshSafetyError("conservative current upper bound exceeds policy")
    if any(
        temperature + measurement.temperature_uncertainty_millic
        > measurement.max_safe_temp_millic
        for temperature in (
            measurement.fixture_temp_millic,
            measurement.charger_temp_millic,
            measurement.cable_temp_millic,
        )
    ):
        raise Nano3FixtureFreshSafetyError("conservative temperature upper bound exceeds policy")
    return measurement


def _parse_proof(value: object) -> Nano3FreshSafetyMeasurementProof:
    item = _object(value, "measurement_proof")
    names = tuple(Nano3FreshSafetyMeasurementProof.__dataclass_fields__)
    _keys(item, names, "measurement_proof")
    if (
        item["algorithm"] != "ed25519"
        or item["detached"] is not True
        or item["role"] != NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_ROLE
        or item["purpose"] != NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_PURPOSE
    ):
        raise Nano3FixtureFreshSafetyError("measurement proof policy differs")
    return Nano3FreshSafetyMeasurementProof(
        algorithm="ed25519",
        key_id=_key_id(item["key_id"], "measurement_proof.key_id"),
        detached=True,
        role=NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_ROLE,
        purpose=NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_PURPOSE,
        public_key_hex=_hex(
            item["public_key_hex"],
            NANO3_FIXTURE_FRESH_SAFETY_PUBLIC_KEY_BYTES,
            "measurement_proof.public_key_hex",
        ),
        signature_hex=_hex(
            item["signature_hex"],
            NANO3_FIXTURE_FRESH_SAFETY_SIGNATURE_BYTES,
            "measurement_proof.signature_hex",
        ),
    )


def _parse_timing(value: object, measurement: Nano3FreshSafetyMeasurement) -> Nano3FreshSafetyTiming:
    item = _object(value, "timing")
    _keys(item, ("acquired_at_utc", "observed_at_utc", "expires_at_utc"), "timing")
    timing = Nano3FreshSafetyTiming(
        _integer(item["acquired_at_utc"], "timing.acquired_at_utc", 1),
        _integer(item["observed_at_utc"], "timing.observed_at_utc", 1),
        _integer(item["expires_at_utc"], "timing.expires_at_utc", 1),
    )
    if not (
        measurement.edm_confirmed_at_utc
        <= measurement.sampled_at_utc
        <= timing.acquired_at_utc
        <= timing.observed_at_utc
        < timing.expires_at_utc
    ):
        raise Nano3FixtureFreshSafetyError("fresh-safety chronology is invalid")
    if (
        timing.acquired_at_utc - measurement.edm_confirmed_at_utc
        > NANO3_FIXTURE_FRESH_SAFETY_MAX_SAMPLE_SPAN_SECONDS
        or timing.observed_at_utc - timing.acquired_at_utc
        > NANO3_FIXTURE_FRESH_SAFETY_MAX_SAMPLE_SPAN_SECONDS
        or timing.expires_at_utc - timing.observed_at_utc
        > NANO3_FIXTURE_FRESH_SAFETY_MAX_TTL_SECONDS
    ):
        raise Nano3FixtureFreshSafetyError("fresh-safety sampling or TTL span exceeds policy")
    return timing


def _parse_signer(value: object) -> Nano3FreshSafetySigner:
    item = _object(value, "signer")
    names = tuple(Nano3FreshSafetySigner.__dataclass_fields__)
    _keys(item, names, "signer")
    if (
        item["algorithm"] != "ed25519"
        or item["detached"] is not True
        or item["role"] != NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_ROLE
        or item["purpose"] != NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_PURPOSE
    ):
        raise Nano3FixtureFreshSafetyError("acquisition signer policy differs")
    return Nano3FreshSafetySigner(
        "ed25519",
        _key_id(item["key_id"], "signer.key_id"),
        True,
        NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_ROLE,
        NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_PURPOSE,
    )


def parse_nano3_fixture_fresh_safety_acquisition(
    record_bytes: bytes,
) -> Nano3FixtureFreshSafetyAcquisition:
    """Parse exact canonical acquisition bytes without performing cryptography."""

    if type(record_bytes) is not bytes or not (
        0 < len(record_bytes) <= NANO3_FIXTURE_FRESH_SAFETY_MAX_RECORD_BYTES
    ):
        raise Nano3FixtureFreshSafetyError(
            "fresh-safety acquisition must be bounded immutable bytes"
        )
    _depth_guard(record_bytes)
    try:
        root = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_duplicate_rejector,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3FixtureFreshSafetyError:
        raise
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3FixtureFreshSafetyError(
            f"cannot parse fresh-safety acquisition: {exc}"
        ) from exc
    root = _object(root, "root")
    names = tuple(Nano3FixtureFreshSafetyAcquisition.__dataclass_fields__)
    _keys(root, names, "root")
    if canonical_nano3_fixture_fresh_safety_bytes(root) != record_bytes:
        raise Nano3FixtureFreshSafetyError(
            "fresh-safety acquisition is not canonical deterministic ASCII JSON"
        )
    if root["schema"] != NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_SCHEMA:
        raise Nano3FixtureFreshSafetyError("unsupported fresh-safety acquisition schema")
    trust = _parse_trust(root["trust"])
    fixture = _parse_fixture(root["fixture"])
    session = _parse_session(root["session"])
    bindings = _parse_bindings(root["bindings"])
    isolation = _parse_isolation(root["isolation"])
    measurement = _parse_measurement(root["measurement"])
    proof = _parse_proof(root["measurement_proof"])
    timing = _parse_timing(root["timing"], measurement)
    signer = _parse_signer(root["signer"])
    if proof.key_id != fixture.measurement_key_id:
        raise Nano3FixtureFreshSafetyError("measurement proof key differs from fixture role key")
    if signer.key_id != fixture.acquisition_key_id:
        raise Nano3FixtureFreshSafetyError("acquisition signer key differs from fixture role key")
    return Nano3FixtureFreshSafetyAcquisition(
        NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_SCHEMA,
        _uuid(root["acquisition_id"], "acquisition_id"),
        trust,
        fixture,
        session,
        bindings,
        isolation,
        measurement,
        proof,
        timing,
        signer,
    )


def build_nano3_fixture_fresh_safety_acquisition(
    *,
    expected_bindings: Nano3FixtureFreshSafetyExpectedBindings,
    measurement_signature: bytes,
    measurement_public_key: bytes,
) -> bytes:
    """Build and reparse exact unsigned acquisition bytes for outer signing."""

    if type(expected_bindings) is not Nano3FixtureFreshSafetyExpectedBindings:
        raise Nano3FixtureFreshSafetyError(
            "expected bindings must use the exact fresh-safety typed class"
        )
    if type(measurement_signature) is not bytes or len(measurement_signature) != 64:
        raise Nano3FixtureFreshSafetyError("measurement signature must be 64 immutable bytes")
    if type(measurement_public_key) is not bytes or len(measurement_public_key) != 32:
        raise Nano3FixtureFreshSafetyError("measurement public key must be 32 immutable bytes")
    proof = Nano3FreshSafetyMeasurementProof(
        "ed25519",
        expected_bindings.fixture.measurement_key_id,
        True,
        NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_ROLE,
        NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_PURPOSE,
        measurement_public_key.hex(),
        measurement_signature.hex(),
    )
    acquisition = Nano3FixtureFreshSafetyAcquisition(
        NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_SCHEMA,
        expected_bindings.acquisition_id,
        expected_bindings.trust,
        expected_bindings.fixture,
        expected_bindings.session,
        expected_bindings.bindings,
        expected_bindings.isolation,
        expected_bindings.measurement,
        proof,
        expected_bindings.timing,
        Nano3FreshSafetySigner(
            "ed25519",
            expected_bindings.fixture.acquisition_key_id,
            True,
            NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_ROLE,
            NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_PURPOSE,
        ),
    )
    raw = canonical_nano3_fixture_fresh_safety_bytes(asdict(acquisition))
    parse_nano3_fixture_fresh_safety_acquisition(raw)
    return raw


def _ed25519_add(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = first
    x2, y2 = second
    product = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_FIELD
    return (
        (x1 * y2 + y1 * x2)
        * pow((1 + product) % _ED25519_FIELD, _ED25519_FIELD - 2, _ED25519_FIELD)
        % _ED25519_FIELD,
        (y1 * y2 + x1 * x2)
        * pow((1 - product) % _ED25519_FIELD, _ED25519_FIELD - 2, _ED25519_FIELD)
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


def _validate_public_key(public_key: object, context: str) -> bytes:
    if type(public_key) is not bytes or len(public_key) != 32:
        raise Nano3FixtureFreshSafetyError(f"{context} must be exactly 32 immutable bytes")
    encoded = int.from_bytes(public_key, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise Nano3FixtureFreshSafetyError(f"{context} encoding is non-canonical")
    y2 = y * y % _ED25519_FIELD
    denominator = (_ED25519_D * y2 + 1) % _ED25519_FIELD
    if denominator == 0:
        raise Nano3FixtureFreshSafetyError(f"{context} encoding is off-curve")
    x2 = (y2 - 1) * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD) % _ED25519_FIELD
    x = pow(x2, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x2:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x2:
        raise Nano3FixtureFreshSafetyError(f"{context} encoding is off-curve")
    if x & 1 != sign:
        x = (-x) % _ED25519_FIELD
    if x == 0 and sign:
        raise Nano3FixtureFreshSafetyError(f"{context} sign bit is non-canonical")
    point = (x, y)
    if _ed25519_multiply(8, point) == (0, 1):
        raise Nano3FixtureFreshSafetyError(f"{context} is small-order")
    if _ed25519_multiply(_ED25519_SUBGROUP_ORDER, point) != (0, 1):
        raise Nano3FixtureFreshSafetyError(f"{context} is not prime-order")
    return public_key


def _validate_signature(signature: object, context: str) -> bytes:
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureFreshSafetyError(f"{context} must be exactly 64 immutable bytes")
    if int.from_bytes(signature[32:], "little") >= _ED25519_SUBGROUP_ORDER:
        raise Nano3FixtureFreshSafetyError(f"{context} scalar is non-canonical")
    return signature


def _verify_signature(record: bytes, signature: bytes, public_key: bytes, key_id: str, context: str) -> str:
    admitted_key = _validate_public_key(public_key, f"{context} public key")
    admitted_signature = _validate_signature(signature, f"{context} signature")
    key_sha256 = hashlib.sha256(admitted_key).hexdigest()
    if key_id != "ed25519-sha256:" + key_sha256:
        raise Nano3FixtureFreshSafetyError(f"{context} key ID differs from supplied key")
    try:
        Ed25519PublicKey.from_public_bytes(admitted_key).verify(admitted_signature, record)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureFreshSafetyError(f"{context} detached signature is invalid") from exc
    return key_sha256


def verify_nano3_fixture_fresh_safety_acquisition(
    *,
    record_bytes: bytes,
    signature: bytes,
    acquisition_public_key: bytes,
    expected_bindings: Nano3FixtureFreshSafetyExpectedBindings,
    verification_time_utc: int,
) -> Nano3FixtureFreshSafetyVerification:
    """Verify the nested measurement and complete acquisition envelope."""

    acquisition = parse_nano3_fixture_fresh_safety_acquisition(record_bytes)
    measurement_public_key = bytes.fromhex(acquisition.measurement_proof.public_key_hex)
    measurement_signature = bytes.fromhex(acquisition.measurement_proof.signature_hex)
    expected_raw = build_nano3_fixture_fresh_safety_acquisition(
        expected_bindings=expected_bindings,
        measurement_signature=measurement_signature,
        measurement_public_key=measurement_public_key,
    )
    if record_bytes != expected_raw:
        raise Nano3FixtureFreshSafetyError(
            "fresh-safety acquisition differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1)
    if not (
        acquisition.timing.observed_at_utc <= now < acquisition.timing.expires_at_utc
        and now - acquisition.timing.observed_at_utc
        < NANO3_FIXTURE_FRESH_SAFETY_MAX_AGE_SECONDS
    ):
        raise Nano3FixtureFreshSafetyError(
            "fresh-safety acquisition is not live within the strict two-second boundary"
        )
    measurement_bytes = canonical_nano3_fixture_fresh_safety_measurement_bytes(
        acquisition.measurement
    )
    measurement_key_sha256 = _verify_signature(
        measurement_bytes,
        measurement_signature,
        measurement_public_key,
        acquisition.fixture.measurement_key_id,
        "measurement",
    )
    acquisition_key_sha256 = _verify_signature(
        record_bytes,
        signature,
        acquisition_public_key,
        acquisition.fixture.acquisition_key_id,
        "acquisition",
    )
    if measurement_key_sha256 == acquisition_key_sha256:
        raise Nano3FixtureFreshSafetyError("measurement and acquisition public keys are not distinct")
    return Nano3FixtureFreshSafetyVerification(
        acquisition=acquisition,
        acquisition_sha256=hashlib.sha256(record_bytes).hexdigest(),
        measurement_sha256=hashlib.sha256(measurement_bytes).hexdigest(),
        acquisition_public_key_sha256=acquisition_key_sha256,
        measurement_public_key_sha256=measurement_key_sha256,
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
