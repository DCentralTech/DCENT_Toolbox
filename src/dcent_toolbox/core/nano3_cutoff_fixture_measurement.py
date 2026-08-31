# SPDX-License-Identifier: GPL-3.0-only
"""Observation-only Nano 3 cutoff-fixture measurement verification.

This module deliberately exposes no capture, device, fixture-control, signing,
release, transmit, or energization API.  It accepts caller-supplied canonical
records and evidence files, verifies one detached Ed25519 signature, derives
conservative timing/thermal facts from integer-only typed traces, and returns
non-authorizing facts.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, Mapping, Optional, Sequence, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_CUTOFF_FIXTURE_MEASUREMENT_SCHEMA = "dcent.nano3.cutoff-fixture-measurement.v1"
NANO3_CUTOFF_TRACE_SCHEMA = "dcent.nano3.cutoff-trace.v1"
NANO3_CUTOFF_ACQUISITION_SCHEMA = "dcent.nano3.cutoff-acquisition-envelope.v1"
NANO3_MEASUREMENT_ATTESTATION_PURPOSE = "observation-only"
NANO3_PASSIVE_HASH_OBSERVATION_METHOD = "passive-validated-nonce-stream"
NANO3_MEASUREMENT_ORIGIN = "caller-supplied-signed-offline-acquisition"

MAX_NANO3_MEASUREMENT_RECORD_BYTES = 256 * 1024
MAX_NANO3_CUTOFF_TRACE_BYTES = 128 * 1024 * 1024
MAX_NANO3_MEASUREMENT_EVIDENCE_FILES = 128
MAX_NANO3_MEASUREMENT_EVIDENCE_FILE_BYTES = 128 * 1024 * 1024
MAX_NANO3_MEASUREMENT_EVIDENCE_TOTAL_BYTES = 512 * 1024 * 1024
MAX_NANO3_CUTOFF_TRACE_SAMPLES = 1_000_000

NANO3_REQUIRED_INSTRUMENT_ROLES = frozenset(
    {
        "asic-rail-voltage",
        "hash-activity",
        "input-current",
        "safety-digital",
        "temperature",
        "timebase",
    }
)

NANO3_REQUIRED_TRIGGERS = {
    "heartbeat-watchdog-loss": "HB-01",
    "supervisor-watchdog-expiry": "CTL-01",
    "thermal-th1-overlimit": "TH-01",
    "thermal-th2-overlimit": "TH-02",
}

NANO3_EVIDENCE_TYPES = frozenset(
    {
        "bom",
        "calibration",
        "cutoff-trace",
        "fixture-firmware",
        "identity",
        "interlock-contract",
        "measurement-plan",
        "raw-acquisition",
        "threshold-basis",
        "wiring",
    }
)

NANO3_ACQUISITION_CHANNEL_ORDER = (
    "tick",
    "fault_active",
    "heartbeat_watchdog_expired",
    "supervisor_watchdog_expired",
    "th1_trip",
    "th2_trip",
    "k1_open",
    "k2_open",
    "edm_both_open",
    "input_current_ma",
    "asic_rail_mv",
    "valid_nonce_count",
    "fan_rpm",
    "th1_millic",
    "th2_millic",
    "hotspot_millic",
)

_PLACEHOLDER_MARKERS = (
    "awaiting",
    "candidate",
    "example",
    "not approved",
    "not-approved",
    "not_approved",
    "pending",
    "placeholder",
    "tbd",
    "to-be-determined",
    "to_be_determined",
    "unapproved",
    "unknown",
    "unverified",
)


class Nano3CutoffFixtureMeasurementError(RuntimeError):
    """A cutoff-fixture measurement failed closed."""


@dataclass(frozen=True)
class Nano3MeasurementEvidence:
    evidence_type: str
    evidence_id: str
    filename: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class Nano3MeasurementPlan:
    plan_id: str
    plan_sha256: str
    plan_evidence_id: str
    campaign_challenge: str


@dataclass(frozen=True)
class Nano3CaptureWindow:
    started_at_utc: int
    ended_at_utc: int
    monotonic_clock_id: str
    tick_hz: int
    first_tick: int
    last_tick: int


@dataclass(frozen=True)
class Nano3MeasuredUnitIdentity:
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    manufacturer_serial: Optional[str]
    identity_method: str
    identity_evidence_id: str
    identity_evidence_sha256: str


@dataclass(frozen=True)
class Nano3MeasuredFixtureIdentity:
    asset_id: str
    serial_number: str
    hardware_revision: str
    identity_evidence_id: str
    identity_evidence_sha256: str
    controller_firmware_sha256: str
    controller_firmware_evidence_id: str
    interlock_contract_sha256: str
    interlock_contract_evidence_id: str
    wiring_sha256: str
    wiring_evidence_id: str
    bom_sha256: str
    bom_evidence_id: str


@dataclass(frozen=True)
class Nano3MeasuredChargerIdentity:
    asset_id: str
    manufacturer: str
    model: str
    serial_number: str
    regional_variant: str
    input_nameplate: str
    qualified_output_voltage_mv: int
    qualified_output_current_ma: int
    identity_evidence_id: str
    identity_evidence_sha256: str


@dataclass(frozen=True)
class Nano3MeasuredCableIdentity:
    asset_id: str
    manufacturer: str
    model: str
    topology: str
    manufacturer_serial: Optional[str]
    e_marker_vdo_sha256: Optional[str]
    integral_lead_parent_charger_asset_id: Optional[str]
    rated_voltage_mv: int
    rated_current_ma: int
    length_mm: int
    identity_evidence_id: str
    identity_evidence_sha256: str


@dataclass(frozen=True)
class Nano3MeasurementInstrument:
    """Instrument contract; absolute uncertainty uses role-native units/ticks."""

    role: str
    asset_id: str
    serial_number: str
    firmware_sha256: Optional[str]
    calibration_evidence_id: str
    calibration_certificate_sha256: str
    calibration_valid_from_utc: int
    calibration_valid_until_utc: int
    uncertainty_ppm: int
    uncertainty_absolute_native_units: int
    bandwidth_hz: int


@dataclass(frozen=True)
class Nano3MeasurementStation:
    asset_id: str
    serial_number: str
    firmware_sha256: str
    independently_powered_timebase: bool
    instruments: Tuple[Nano3MeasurementInstrument, ...]


@dataclass(frozen=True)
class Nano3MeasurementDefinitions:
    asic_rail_probe_point_id: str
    asic_rail_off_threshold_mv: int
    asic_rail_threshold_basis_evidence_id: str
    asic_rail_threshold_basis_sha256: str
    input_current_off_threshold_ma: int
    hash_observation_method: str
    hash_quiet_window_ms: int
    coast_down_return_margin_millic: int
    maximum_sample_interval_ticks: int
    minimum_acquisition_bandwidth_hz: int


@dataclass(frozen=True)
class Nano3MeasurementTrial:
    trial_id: str
    fault_matrix_id: str
    trigger_type: str
    trace_evidence_id: str
    raw_acquisition_evidence_ids: Tuple[str, ...]


@dataclass(frozen=True)
class Nano3MeasurementAttestation:
    algorithm: str
    trust_anchor_id: str
    detached: bool
    purpose: str


@dataclass(frozen=True)
class Nano3CutoffFixtureMeasurement:
    schema: str
    measurement_id: str
    measurement_generation: int
    measurement_plan: Nano3MeasurementPlan
    capture_window: Nano3CaptureWindow
    unit: Nano3MeasuredUnitIdentity
    fixture: Nano3MeasuredFixtureIdentity
    charger: Nano3MeasuredChargerIdentity
    output_cable: Nano3MeasuredCableIdentity
    measurement_station: Nano3MeasurementStation
    definitions: Nano3MeasurementDefinitions
    trials: Tuple[Nano3MeasurementTrial, ...]
    evidence: Tuple[Nano3MeasurementEvidence, ...]
    attestation: Nano3MeasurementAttestation


@dataclass(frozen=True)
class Nano3CutoffTraceSample:
    tick: int
    fault_active: bool
    heartbeat_watchdog_expired: bool
    supervisor_watchdog_expired: bool
    th1_trip: bool
    th2_trip: bool
    k1_open: bool
    k2_open: bool
    edm_both_open: bool
    input_current_ma: int
    asic_rail_mv: int
    valid_nonce_count: int
    fan_rpm: int
    th1_millic: int
    th2_millic: int
    hotspot_millic: int


@dataclass(frozen=True)
class Nano3CutoffTrace:
    schema: str
    measurement_id: str
    measurement_generation: int
    campaign_challenge: str
    trial_id: str
    fault_matrix_id: str
    unit_asset_id: str
    fixture_asset_id: str
    charger_asset_id: str
    cable_asset_id: str
    tick_hz: int
    samples: Tuple[Nano3CutoffTraceSample, ...]


@dataclass(frozen=True)
class Nano3TimingBounds:
    lower_ms: int
    upper_ms: int


@dataclass(frozen=True)
class Nano3CutoffTrialMetrics:
    trial_id: str
    fault_matrix_id: str
    trigger_type: str
    fault_to_contact_commands_open: Nano3TimingBounds
    fault_to_contactor_release_edm_confirmed: Nano3TimingBounds
    fault_to_input_off: Nano3TimingBounds
    fault_to_last_valid_nonce_observed: Nano3TimingBounds
    fault_to_passive_nonce_quiet_confirmation: Nano3TimingBounds
    fault_to_rail_collapse: Nano3TimingBounds
    watchdog_expiry_to_cut: Optional[Nano3TimingBounds]
    post_cut_temperature_rise_millic: int
    post_cut_peak_temperature_millic: int
    coast_down: Nano3TimingBounds


@dataclass(frozen=True)
class Nano3CutoffCampaignMetrics:
    worst_case_contact_commands_open_upper_ms: int
    worst_case_contactor_release_edm_confirmed_upper_ms: int
    worst_case_input_off_upper_ms: int
    worst_case_last_valid_nonce_observed_upper_ms: int
    worst_case_passive_nonce_quiet_confirmation_upper_ms: int
    worst_case_rail_collapse_upper_ms: int
    worst_case_watchdog_expiry_to_cut_upper_ms: int
    worst_case_post_cut_temperature_rise_millic: int
    worst_case_post_cut_peak_temperature_millic: int
    worst_case_coast_down_upper_ms: int


@dataclass(frozen=True)
class Nano3CutoffAcquisitionEnvelope:
    acquisition_id: str
    measurement_id: str
    measurement_generation: int
    campaign_challenge: str
    trial_id: str
    fault_matrix_id: str
    unit_asset_id: str
    unit_identity_evidence_sha256: str
    fixture_asset_id: str
    charger_asset_id: str
    cable_asset_id: str
    station_asset_id: str
    station_serial_number: str
    station_firmware_sha256: str
    typed_trace_sha256: str
    monotonic_clock_id: str
    tick_hz: int
    channel_order: Tuple[str, ...]
    sample_rows: Tuple[Tuple[int, ...], ...]
    producer_trust_anchor_id: str


@dataclass(frozen=True)
class Nano3CutoffExpectedBindings:
    """Independent verifier inputs; no value is learned from the signed record."""

    measurement_public_key: bytes
    measurement_trust_anchor_id: str
    acquisition_public_key: bytes
    acquisition_trust_anchor_id: str
    measurement_id: str
    measurement_generation: int
    campaign_challenge: str
    plan_id: str
    plan_sha256: str
    capture_window: Nano3CaptureWindow
    unit: Nano3MeasuredUnitIdentity
    fixture: Nano3MeasuredFixtureIdentity
    charger: Nano3MeasuredChargerIdentity
    output_cable: Nano3MeasuredCableIdentity
    measurement_station: Nano3MeasurementStation
    definitions: Nano3MeasurementDefinitions


@dataclass(frozen=True)
class Nano3CutoffFixtureMeasurementVerification:
    measurement: Nano3CutoffFixtureMeasurement
    record_sha256: str
    measurement_public_key_sha256: str
    evidence_total_bytes: int
    evidence_files_verified: Tuple[str, ...]
    trial_metrics: Tuple[Nano3CutoffTrialMetrics, ...]
    campaign_metrics: Nano3CutoffCampaignMetrics
    measurement_origin: str = field(default=NANO3_MEASUREMENT_ORIGIN, init=False)
    device_contact: str = field(default="none", init=False)
    exact_unit_cryptographically_proven: bool = field(default=False, init=False)
    physical_measurements_proven: bool = field(default=False, init=False)
    authorizes_destructive_flash: bool = field(default=False, init=False)
    native_tx_authorized: bool = field(default=False, init=False)
    native_energization_authorized: bool = field(default=False, init=False)


def _reject_duplicate_json_keys(
    pairs: Iterable[Tuple[str, object]],
) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3CutoffFixtureMeasurementError(f"measurement repeats JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer_json_number(value: str) -> object:
    raise Nano3CutoffFixtureMeasurementError(
        f"measurement contains non-integer JSON number {value!r}"
    )


def _canonical_json_bytes(value: Mapping[str, object], context: str) -> bytes:
    if not isinstance(value, Mapping):
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be an object")
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise Nano3CutoffFixtureMeasurementError(
            f"{context} cannot be encoded as canonical JSON: {exc}"
        ) from exc


def canonical_nano3_cutoff_fixture_measurement_bytes(
    value: Mapping[str, object],
) -> bytes:
    """Return canonical ASCII JSON bytes for a measurement record."""

    return _canonical_json_bytes(value, "measurement record")


def canonical_nano3_cutoff_trace_bytes(value: Mapping[str, object]) -> bytes:
    """Return canonical ASCII JSON bytes for a typed cutoff trace."""

    return _canonical_json_bytes(value, "cutoff trace")


def _decode_canonical_object(data: bytes, *, context: str, maximum_bytes: int) -> Dict[str, object]:
    if not isinstance(data, bytes):
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be supplied as bytes")
    if not 0 < len(data) <= maximum_bytes:
        raise Nano3CutoffFixtureMeasurementError(f"{context} size is outside the admitted bound")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be canonical ASCII JSON") from exc
    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_float=_reject_non_integer_json_number,
            parse_constant=_reject_non_integer_json_number,
        )
    except Nano3CutoffFixtureMeasurementError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3CutoffFixtureMeasurementError(f"{context} is invalid JSON: {exc}") from exc
    root = _require_object(decoded, context)
    if _canonical_json_bytes(root, context) != data:
        raise Nano3CutoffFixtureMeasurementError(f"{context} bytes are not in canonical JSON form")
    return root


def _require_object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be an object")
    return value


def _require_exact_keys(value: Mapping[str, object], keys: Sequence[str], context: str) -> None:
    expected = set(keys)
    observed = set(value)
    if observed != expected:
        missing = sorted(expected - observed)
        extra = sorted(observed - expected)
        raise Nano3CutoffFixtureMeasurementError(
            f"{context} keys differ: missing={missing}, extra={extra}"
        )


def _require_text(value: object, context: str, *, maximum_length: int = 256) -> str:
    if not isinstance(value, str):
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be text")
    text = value.strip()
    if text != value or not text or len(text) > maximum_length:
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be non-empty trimmed text")
    lowered = text.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be a non-placeholder value")
    return text


def _require_optional_text(value: object, context: str) -> Optional[str]:
    if value is None:
        return None
    return _require_text(value, context)


def _require_bool(value: object, context: str) -> bool:
    if not isinstance(value, bool):
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be boolean")
    return value


def _require_integer(value: object, context: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be an integer")
    if not minimum <= value <= maximum:
        raise Nano3CutoffFixtureMeasurementError(f"{context} is outside {minimum}..{maximum}")
    return value


def _require_sha256(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or value.lower() != value
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be a nonzero lowercase SHA-256")
    return value


def _require_challenge(value: object, context: str) -> str:
    return _require_sha256(value, context)


def _require_filename(value: object, context: str) -> str:
    filename = _require_text(value, context, maximum_length=128)
    if (
        filename in {".", ".."}
        or "/" in filename
        or "\\" in filename
        or Path(filename).name != filename
    ):
        raise Nano3CutoffFixtureMeasurementError(f"{context} must be a portable evidence basename")
    return filename


def _parse_evidence(value: object) -> Tuple[Nano3MeasurementEvidence, ...]:
    if not isinstance(value, list):
        raise Nano3CutoffFixtureMeasurementError("evidence must be an array")
    if not value or len(value) > MAX_NANO3_MEASUREMENT_EVIDENCE_FILES:
        raise Nano3CutoffFixtureMeasurementError("evidence count is outside the admitted bound")
    out = []
    ids = set()
    filenames = set()
    for index, raw in enumerate(value):
        item = _require_object(raw, f"evidence[{index}]")
        _require_exact_keys(
            item,
            ("evidence_type", "evidence_id", "filename", "sha256", "size_bytes"),
            f"evidence[{index}]",
        )
        evidence_type = _require_text(item["evidence_type"], f"evidence[{index}].evidence_type")
        if evidence_type not in NANO3_EVIDENCE_TYPES:
            raise Nano3CutoffFixtureMeasurementError(
                f"evidence type {evidence_type!r} is not admitted"
            )
        evidence_id = _require_text(
            item["evidence_id"], f"evidence[{index}].evidence_id", maximum_length=128
        )
        filename = _require_filename(item["filename"], f"evidence[{index}].filename")
        if evidence_id in ids or filename in filenames:
            raise Nano3CutoffFixtureMeasurementError("evidence IDs and filenames must be unique")
        ids.add(evidence_id)
        filenames.add(filename)
        out.append(
            Nano3MeasurementEvidence(
                evidence_type=evidence_type,
                evidence_id=evidence_id,
                filename=filename,
                sha256=_require_sha256(item["sha256"], f"evidence[{index}].sha256"),
                size_bytes=_require_integer(
                    item["size_bytes"],
                    f"evidence[{index}].size_bytes",
                    minimum=1,
                    maximum=MAX_NANO3_MEASUREMENT_EVIDENCE_FILE_BYTES,
                ),
            )
        )
    key = lambda item: (item.evidence_type, item.evidence_id, item.filename)
    if out != sorted(out, key=key):
        raise Nano3CutoffFixtureMeasurementError(
            "evidence is not in canonical type/id/filename order"
        )
    if sum(item.size_bytes for item in out) > MAX_NANO3_MEASUREMENT_EVIDENCE_TOTAL_BYTES:
        raise Nano3CutoffFixtureMeasurementError(
            "declared evidence total exceeds the admitted bound"
        )
    return tuple(out)


def _parse_plan(value: object) -> Nano3MeasurementPlan:
    item = _require_object(value, "measurement_plan")
    _require_exact_keys(
        item,
        ("plan_id", "plan_sha256", "plan_evidence_id", "campaign_challenge"),
        "measurement_plan",
    )
    return Nano3MeasurementPlan(
        plan_id=_require_text(item["plan_id"], "measurement_plan.plan_id"),
        plan_sha256=_require_sha256(item["plan_sha256"], "measurement_plan.plan_sha256"),
        plan_evidence_id=_require_text(
            item["plan_evidence_id"], "measurement_plan.plan_evidence_id"
        ),
        campaign_challenge=_require_challenge(
            item["campaign_challenge"], "measurement_plan.campaign_challenge"
        ),
    )


def _parse_capture_window(value: object) -> Nano3CaptureWindow:
    item = _require_object(value, "capture_window")
    _require_exact_keys(
        item,
        (
            "started_at_utc",
            "ended_at_utc",
            "monotonic_clock_id",
            "tick_hz",
            "first_tick",
            "last_tick",
        ),
        "capture_window",
    )
    started = _require_integer(
        item["started_at_utc"], "capture_window.started_at_utc", minimum=1, maximum=2**63 - 1
    )
    ended = _require_integer(
        item["ended_at_utc"], "capture_window.ended_at_utc", minimum=1, maximum=2**63 - 1
    )
    first_tick = _require_integer(
        item["first_tick"], "capture_window.first_tick", minimum=0, maximum=2**63 - 1
    )
    last_tick = _require_integer(
        item["last_tick"], "capture_window.last_tick", minimum=0, maximum=2**63 - 1
    )
    if ended <= started or last_tick <= first_tick:
        raise Nano3CutoffFixtureMeasurementError("capture window is empty or reversed")
    return Nano3CaptureWindow(
        started_at_utc=started,
        ended_at_utc=ended,
        monotonic_clock_id=_require_text(
            item["monotonic_clock_id"], "capture_window.monotonic_clock_id"
        ),
        tick_hz=_require_integer(
            item["tick_hz"], "capture_window.tick_hz", minimum=1, maximum=1_000_000_000
        ),
        first_tick=first_tick,
        last_tick=last_tick,
    )


def _parse_unit(value: object) -> Nano3MeasuredUnitIdentity:
    item = _require_object(value, "unit")
    _require_exact_keys(
        item,
        (
            "model",
            "model_profile_revision",
            "hardware_revision",
            "unit_asset_id",
            "manufacturer_serial",
            "identity_method",
            "identity_evidence_id",
            "identity_evidence_sha256",
        ),
        "unit",
    )
    model = _require_text(item["model"], "unit.model")
    if model != "nano3":
        raise Nano3CutoffFixtureMeasurementError("unit.model must be exactly 'nano3'")
    return Nano3MeasuredUnitIdentity(
        model=model,
        model_profile_revision=_require_text(
            item["model_profile_revision"], "unit.model_profile_revision"
        ),
        hardware_revision=_require_text(item["hardware_revision"], "unit.hardware_revision"),
        unit_asset_id=_require_text(item["unit_asset_id"], "unit.unit_asset_id"),
        manufacturer_serial=_require_optional_text(
            item["manufacturer_serial"], "unit.manufacturer_serial"
        ),
        identity_method=_require_text(item["identity_method"], "unit.identity_method"),
        identity_evidence_id=_require_text(
            item["identity_evidence_id"], "unit.identity_evidence_id"
        ),
        identity_evidence_sha256=_require_sha256(
            item["identity_evidence_sha256"], "unit.identity_evidence_sha256"
        ),
    )


def _parse_fixture(value: object) -> Nano3MeasuredFixtureIdentity:
    item = _require_object(value, "power_chain.fixture")
    keys = (
        "asset_id",
        "serial_number",
        "hardware_revision",
        "identity_evidence_id",
        "identity_evidence_sha256",
        "controller_firmware_sha256",
        "controller_firmware_evidence_id",
        "interlock_contract_sha256",
        "interlock_contract_evidence_id",
        "wiring_sha256",
        "wiring_evidence_id",
        "bom_sha256",
        "bom_evidence_id",
    )
    _require_exact_keys(item, keys, "power_chain.fixture")
    return Nano3MeasuredFixtureIdentity(
        asset_id=_require_text(item["asset_id"], "power_chain.fixture.asset_id"),
        serial_number=_require_text(item["serial_number"], "power_chain.fixture.serial_number"),
        hardware_revision=_require_text(
            item["hardware_revision"], "power_chain.fixture.hardware_revision"
        ),
        identity_evidence_id=_require_text(
            item["identity_evidence_id"], "power_chain.fixture.identity_evidence_id"
        ),
        identity_evidence_sha256=_require_sha256(
            item["identity_evidence_sha256"],
            "power_chain.fixture.identity_evidence_sha256",
        ),
        controller_firmware_sha256=_require_sha256(
            item["controller_firmware_sha256"],
            "power_chain.fixture.controller_firmware_sha256",
        ),
        controller_firmware_evidence_id=_require_text(
            item["controller_firmware_evidence_id"],
            "power_chain.fixture.controller_firmware_evidence_id",
        ),
        interlock_contract_sha256=_require_sha256(
            item["interlock_contract_sha256"],
            "power_chain.fixture.interlock_contract_sha256",
        ),
        interlock_contract_evidence_id=_require_text(
            item["interlock_contract_evidence_id"],
            "power_chain.fixture.interlock_contract_evidence_id",
        ),
        wiring_sha256=_require_sha256(item["wiring_sha256"], "power_chain.fixture.wiring_sha256"),
        wiring_evidence_id=_require_text(
            item["wiring_evidence_id"], "power_chain.fixture.wiring_evidence_id"
        ),
        bom_sha256=_require_sha256(item["bom_sha256"], "power_chain.fixture.bom_sha256"),
        bom_evidence_id=_require_text(
            item["bom_evidence_id"], "power_chain.fixture.bom_evidence_id"
        ),
    )


def _parse_charger(value: object) -> Nano3MeasuredChargerIdentity:
    item = _require_object(value, "power_chain.charger")
    keys = (
        "asset_id",
        "manufacturer",
        "model",
        "serial_number",
        "regional_variant",
        "input_nameplate",
        "qualified_output_voltage_mv",
        "qualified_output_current_ma",
        "identity_evidence_id",
        "identity_evidence_sha256",
    )
    _require_exact_keys(item, keys, "power_chain.charger")
    voltage = _require_integer(
        item["qualified_output_voltage_mv"],
        "power_chain.charger.qualified_output_voltage_mv",
        minimum=1,
        maximum=48_000,
    )
    current = _require_integer(
        item["qualified_output_current_ma"],
        "power_chain.charger.qualified_output_current_ma",
        minimum=1,
        maximum=5_000,
    )
    if voltage != 28_000 or current != 5_000:
        raise Nano3CutoffFixtureMeasurementError(
            "Nano 3 charger qualification must be exactly 28000 mV and 5000 mA"
        )
    return Nano3MeasuredChargerIdentity(
        asset_id=_require_text(item["asset_id"], "power_chain.charger.asset_id"),
        manufacturer=_require_text(item["manufacturer"], "power_chain.charger.manufacturer"),
        model=_require_text(item["model"], "power_chain.charger.model"),
        serial_number=_require_text(item["serial_number"], "power_chain.charger.serial_number"),
        regional_variant=_require_text(
            item["regional_variant"], "power_chain.charger.regional_variant"
        ),
        input_nameplate=_require_text(
            item["input_nameplate"], "power_chain.charger.input_nameplate"
        ),
        qualified_output_voltage_mv=voltage,
        qualified_output_current_ma=current,
        identity_evidence_id=_require_text(
            item["identity_evidence_id"], "power_chain.charger.identity_evidence_id"
        ),
        identity_evidence_sha256=_require_sha256(
            item["identity_evidence_sha256"],
            "power_chain.charger.identity_evidence_sha256",
        ),
    )


def _parse_cable(
    value: object, charger: Nano3MeasuredChargerIdentity
) -> Nano3MeasuredCableIdentity:
    item = _require_object(value, "power_chain.output_cable")
    keys = (
        "asset_id",
        "manufacturer",
        "model",
        "topology",
        "manufacturer_serial",
        "e_marker_vdo_sha256",
        "integral_lead_parent_charger_asset_id",
        "rated_voltage_mv",
        "rated_current_ma",
        "length_mm",
        "identity_evidence_id",
        "identity_evidence_sha256",
    )
    _require_exact_keys(item, keys, "power_chain.output_cable")
    topology = _require_text(item["topology"], "power_chain.output_cable.topology")
    if topology not in {"captive", "detachable"}:
        raise Nano3CutoffFixtureMeasurementError(
            "output-cable topology must be 'captive' or 'detachable'"
        )
    serial_number = _require_optional_text(
        item["manufacturer_serial"], "power_chain.output_cable.manufacturer_serial"
    )
    e_marker = item["e_marker_vdo_sha256"]
    parent = item["integral_lead_parent_charger_asset_id"]
    if topology == "detachable":
        if serial_number is None:
            raise Nano3CutoffFixtureMeasurementError(
                "detachable output cable requires a manufacturer serial"
            )
        parsed_e_marker = _require_sha256(e_marker, "power_chain.output_cable.e_marker_vdo_sha256")
        if parent is not None:
            raise Nano3CutoffFixtureMeasurementError(
                "detachable output cable cannot name an integral charger parent"
            )
        parsed_parent = None
    else:
        if e_marker is not None:
            raise Nano3CutoffFixtureMeasurementError(
                "captive output lead cannot claim a detachable e-marker record"
            )
        parsed_e_marker = None
        parsed_parent = _require_text(
            parent, "power_chain.output_cable.integral_lead_parent_charger_asset_id"
        )
        if parsed_parent != charger.asset_id:
            raise Nano3CutoffFixtureMeasurementError(
                "captive output lead is not bound to the exact charger asset"
            )
    rated_voltage = _require_integer(
        item["rated_voltage_mv"],
        "power_chain.output_cable.rated_voltage_mv",
        minimum=1,
        maximum=50_000,
    )
    rated_current = _require_integer(
        item["rated_current_ma"],
        "power_chain.output_cable.rated_current_ma",
        minimum=1,
        maximum=5_000,
    )
    if (
        rated_voltage < charger.qualified_output_voltage_mv
        or rated_current < charger.qualified_output_current_ma
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "output-cable ratings are below the exact charger qualification"
        )
    return Nano3MeasuredCableIdentity(
        asset_id=_require_text(item["asset_id"], "power_chain.output_cable.asset_id"),
        manufacturer=_require_text(item["manufacturer"], "power_chain.output_cable.manufacturer"),
        model=_require_text(item["model"], "power_chain.output_cable.model"),
        topology=topology,
        manufacturer_serial=serial_number,
        e_marker_vdo_sha256=parsed_e_marker,
        integral_lead_parent_charger_asset_id=parsed_parent,
        rated_voltage_mv=rated_voltage,
        rated_current_ma=rated_current,
        length_mm=_require_integer(
            item["length_mm"],
            "power_chain.output_cable.length_mm",
            minimum=1,
            maximum=10_000,
        ),
        identity_evidence_id=_require_text(
            item["identity_evidence_id"],
            "power_chain.output_cable.identity_evidence_id",
        ),
        identity_evidence_sha256=_require_sha256(
            item["identity_evidence_sha256"],
            "power_chain.output_cable.identity_evidence_sha256",
        ),
    )


def _parse_power_chain(
    value: object,
) -> Tuple[
    Nano3MeasuredFixtureIdentity,
    Nano3MeasuredChargerIdentity,
    Nano3MeasuredCableIdentity,
]:
    item = _require_object(value, "power_chain")
    _require_exact_keys(item, ("fixture", "charger", "output_cable"), "power_chain")
    fixture = _parse_fixture(item["fixture"])
    charger = _parse_charger(item["charger"])
    cable = _parse_cable(item["output_cable"], charger)
    return fixture, charger, cable


def _parse_measurement_station(
    value: object, capture: Nano3CaptureWindow
) -> Nano3MeasurementStation:
    item = _require_object(value, "measurement_station")
    _require_exact_keys(
        item,
        (
            "asset_id",
            "serial_number",
            "firmware_sha256",
            "independently_powered_timebase",
            "instruments",
        ),
        "measurement_station",
    )
    if (
        _require_bool(
            item["independently_powered_timebase"],
            "measurement_station.independently_powered_timebase",
        )
        is not True
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "measurement station requires an independently powered timebase"
        )
    raw_instruments = item["instruments"]
    if not isinstance(raw_instruments, list) or not raw_instruments:
        raise Nano3CutoffFixtureMeasurementError(
            "measurement_station.instruments must be a non-empty array"
        )
    instruments = []
    roles = set()
    for index, raw in enumerate(raw_instruments):
        instrument = _require_object(raw, f"measurement_station.instruments[{index}]")
        _require_exact_keys(
            instrument,
            (
                "role",
                "asset_id",
                "serial_number",
                "firmware_sha256",
                "calibration_evidence_id",
                "calibration_certificate_sha256",
                "calibration_valid_from_utc",
                "calibration_valid_until_utc",
                "uncertainty_ppm",
                "uncertainty_absolute_native_units",
                "bandwidth_hz",
            ),
            f"measurement_station.instruments[{index}]",
        )
        role = _require_text(instrument["role"], f"measurement_station.instruments[{index}].role")
        if role not in NANO3_REQUIRED_INSTRUMENT_ROLES or role in roles:
            raise Nano3CutoffFixtureMeasurementError(
                "measurement instrument roles must be unique and admitted"
            )
        roles.add(role)
        valid_from = _require_integer(
            instrument["calibration_valid_from_utc"],
            f"measurement_station.instruments[{index}].calibration_valid_from_utc",
            minimum=1,
            maximum=2**63 - 1,
        )
        valid_until = _require_integer(
            instrument["calibration_valid_until_utc"],
            f"measurement_station.instruments[{index}].calibration_valid_until_utc",
            minimum=1,
            maximum=2**63 - 1,
        )
        if not (valid_from <= capture.started_at_utc and valid_until >= capture.ended_at_utc):
            raise Nano3CutoffFixtureMeasurementError(
                f"measurement instrument {role!r} calibration does not cover capture"
            )
        firmware = instrument["firmware_sha256"]
        parsed_firmware = (
            None
            if firmware is None
            else _require_sha256(
                firmware,
                f"measurement_station.instruments[{index}].firmware_sha256",
            )
        )
        instruments.append(
            Nano3MeasurementInstrument(
                role=role,
                asset_id=_require_text(
                    instrument["asset_id"],
                    f"measurement_station.instruments[{index}].asset_id",
                ),
                serial_number=_require_text(
                    instrument["serial_number"],
                    f"measurement_station.instruments[{index}].serial_number",
                ),
                firmware_sha256=parsed_firmware,
                calibration_evidence_id=_require_text(
                    instrument["calibration_evidence_id"],
                    f"measurement_station.instruments[{index}].calibration_evidence_id",
                ),
                calibration_certificate_sha256=_require_sha256(
                    instrument["calibration_certificate_sha256"],
                    f"measurement_station.instruments[{index}].calibration_certificate_sha256",
                ),
                calibration_valid_from_utc=valid_from,
                calibration_valid_until_utc=valid_until,
                uncertainty_ppm=_require_integer(
                    instrument["uncertainty_ppm"],
                    f"measurement_station.instruments[{index}].uncertainty_ppm",
                    minimum=0,
                    maximum=1_000_000,
                ),
                uncertainty_absolute_native_units=_require_integer(
                    instrument["uncertainty_absolute_native_units"],
                    f"measurement_station.instruments[{index}].uncertainty_absolute_native_units",
                    minimum=0,
                    maximum=1_000_000,
                ),
                bandwidth_hz=_require_integer(
                    instrument["bandwidth_hz"],
                    f"measurement_station.instruments[{index}].bandwidth_hz",
                    minimum=1,
                    maximum=1_000_000_000,
                ),
            )
        )
    if roles != NANO3_REQUIRED_INSTRUMENT_ROLES:
        raise Nano3CutoffFixtureMeasurementError(
            "measurement station is missing required instrument roles"
        )
    if instruments != sorted(instruments, key=lambda instrument: instrument.role):
        raise Nano3CutoffFixtureMeasurementError(
            "measurement instruments are not in canonical role order"
        )
    return Nano3MeasurementStation(
        asset_id=_require_text(item["asset_id"], "measurement_station.asset_id"),
        serial_number=_require_text(item["serial_number"], "measurement_station.serial_number"),
        firmware_sha256=_require_sha256(
            item["firmware_sha256"], "measurement_station.firmware_sha256"
        ),
        independently_powered_timebase=True,
        instruments=tuple(instruments),
    )


def _parse_definitions(value: object) -> Nano3MeasurementDefinitions:
    item = _require_object(value, "measurement_definitions")
    _require_exact_keys(
        item,
        (
            "asic_rail_probe_point_id",
            "asic_rail_off_threshold_mv",
            "asic_rail_threshold_basis_evidence_id",
            "asic_rail_threshold_basis_sha256",
            "input_current_off_threshold_ma",
            "hash_observation_method",
            "hash_quiet_window_ms",
            "coast_down_return_margin_millic",
            "maximum_sample_interval_ticks",
            "minimum_acquisition_bandwidth_hz",
        ),
        "measurement_definitions",
    )
    method = _require_text(
        item["hash_observation_method"],
        "measurement_definitions.hash_observation_method",
    )
    if method != NANO3_PASSIVE_HASH_OBSERVATION_METHOD:
        raise Nano3CutoffFixtureMeasurementError(
            "hash observation method is not the admitted passive nonce stream"
        )
    return Nano3MeasurementDefinitions(
        asic_rail_probe_point_id=_require_text(
            item["asic_rail_probe_point_id"],
            "measurement_definitions.asic_rail_probe_point_id",
        ),
        asic_rail_off_threshold_mv=_require_integer(
            item["asic_rail_off_threshold_mv"],
            "measurement_definitions.asic_rail_off_threshold_mv",
            minimum=1,
            maximum=28_000,
        ),
        asic_rail_threshold_basis_evidence_id=_require_text(
            item["asic_rail_threshold_basis_evidence_id"],
            "measurement_definitions.asic_rail_threshold_basis_evidence_id",
        ),
        asic_rail_threshold_basis_sha256=_require_sha256(
            item["asic_rail_threshold_basis_sha256"],
            "measurement_definitions.asic_rail_threshold_basis_sha256",
        ),
        input_current_off_threshold_ma=_require_integer(
            item["input_current_off_threshold_ma"],
            "measurement_definitions.input_current_off_threshold_ma",
            minimum=0,
            maximum=5_000,
        ),
        hash_observation_method=method,
        hash_quiet_window_ms=_require_integer(
            item["hash_quiet_window_ms"],
            "measurement_definitions.hash_quiet_window_ms",
            minimum=1,
            maximum=60_000,
        ),
        coast_down_return_margin_millic=_require_integer(
            item["coast_down_return_margin_millic"],
            "measurement_definitions.coast_down_return_margin_millic",
            minimum=0,
            maximum=50_000,
        ),
        maximum_sample_interval_ticks=_require_integer(
            item["maximum_sample_interval_ticks"],
            "measurement_definitions.maximum_sample_interval_ticks",
            minimum=1,
            maximum=1_000_000_000,
        ),
        minimum_acquisition_bandwidth_hz=_require_integer(
            item["minimum_acquisition_bandwidth_hz"],
            "measurement_definitions.minimum_acquisition_bandwidth_hz",
            minimum=1,
            maximum=1_000_000_000,
        ),
    )


def _parse_trials(value: object) -> Tuple[Nano3MeasurementTrial, ...]:
    if not isinstance(value, list) or not value or len(value) > 256:
        raise Nano3CutoffFixtureMeasurementError("trials must be a non-empty bounded array")
    out = []
    ids = set()
    trigger_counts: Dict[str, int] = {}
    for index, raw in enumerate(value):
        item = _require_object(raw, f"trials[{index}]")
        _require_exact_keys(
            item,
            (
                "trial_id",
                "fault_matrix_id",
                "trigger_type",
                "trace_evidence_id",
                "raw_acquisition_evidence_ids",
            ),
            f"trials[{index}]",
        )
        trial_id = _require_text(item["trial_id"], f"trials[{index}].trial_id")
        if trial_id in ids:
            raise Nano3CutoffFixtureMeasurementError("trial IDs must be unique")
        ids.add(trial_id)
        trigger = _require_text(item["trigger_type"], f"trials[{index}].trigger_type")
        if trigger not in NANO3_REQUIRED_TRIGGERS:
            raise Nano3CutoffFixtureMeasurementError(f"trial trigger {trigger!r} is not admitted")
        fault_id = _require_text(item["fault_matrix_id"], f"trials[{index}].fault_matrix_id")
        if fault_id != NANO3_REQUIRED_TRIGGERS[trigger]:
            raise Nano3CutoffFixtureMeasurementError(
                "trial trigger does not match its exact fault-matrix ID"
            )
        raw_ids = item["raw_acquisition_evidence_ids"]
        if not isinstance(raw_ids, list) or not raw_ids:
            raise Nano3CutoffFixtureMeasurementError(
                f"trials[{index}].raw_acquisition_evidence_ids must be a non-empty array"
            )
        parsed_raw = tuple(
            _require_text(raw_id, f"trials[{index}].raw_acquisition_evidence_ids")
            for raw_id in raw_ids
        )
        if len(set(parsed_raw)) != len(parsed_raw) or parsed_raw != tuple(sorted(parsed_raw)):
            raise Nano3CutoffFixtureMeasurementError(
                "raw waveform evidence IDs must be unique and sorted"
            )
        trigger_counts[trigger] = trigger_counts.get(trigger, 0) + 1
        out.append(
            Nano3MeasurementTrial(
                trial_id=trial_id,
                fault_matrix_id=fault_id,
                trigger_type=trigger,
                trace_evidence_id=_require_text(
                    item["trace_evidence_id"], f"trials[{index}].trace_evidence_id"
                ),
                raw_acquisition_evidence_ids=parsed_raw,
            )
        )
    if out != sorted(out, key=lambda trial: trial.trial_id):
        raise Nano3CutoffFixtureMeasurementError("trials are not in canonical trial-ID order")
    missing = sorted(set(NANO3_REQUIRED_TRIGGERS) - set(trigger_counts))
    if missing:
        raise Nano3CutoffFixtureMeasurementError(
            f"measurement is missing required trigger types: {missing}"
        )
    return tuple(out)


def _parse_attestation(value: object) -> Nano3MeasurementAttestation:
    item = _require_object(value, "measurement_attestation")
    _require_exact_keys(
        item,
        ("algorithm", "trust_anchor_id", "detached", "purpose"),
        "measurement_attestation",
    )
    if item["algorithm"] != "ed25519" or item["detached"] is not True:
        raise Nano3CutoffFixtureMeasurementError("measurement attestation must be detached Ed25519")
    if item["purpose"] != NANO3_MEASUREMENT_ATTESTATION_PURPOSE:
        raise Nano3CutoffFixtureMeasurementError(
            "measurement attestation purpose must be observation-only"
        )
    return Nano3MeasurementAttestation(
        algorithm="ed25519",
        trust_anchor_id=_require_text(
            item["trust_anchor_id"], "measurement_attestation.trust_anchor_id"
        ),
        detached=True,
        purpose=NANO3_MEASUREMENT_ATTESTATION_PURPOSE,
    )


def _evidence_by_id(
    evidence: Sequence[Nano3MeasurementEvidence],
) -> Dict[str, Nano3MeasurementEvidence]:
    return {item.evidence_id: item for item in evidence}


def _require_evidence_reference(
    evidence: Mapping[str, Nano3MeasurementEvidence],
    evidence_id: str,
    expected_type: str,
    expected_sha256: Optional[str] = None,
) -> None:
    item = evidence.get(evidence_id)
    if item is None or item.evidence_type != expected_type:
        raise Nano3CutoffFixtureMeasurementError(
            f"evidence reference {evidence_id!r} is absent or has the wrong type"
        )
    if expected_sha256 is not None and item.sha256 != expected_sha256:
        raise Nano3CutoffFixtureMeasurementError(
            f"evidence reference {evidence_id!r} SHA-256 does not match its binding"
        )


def _validate_evidence_bindings(
    measurement: Nano3CutoffFixtureMeasurement,
) -> None:
    evidence = _evidence_by_id(measurement.evidence)
    referenced = set()

    def require(evidence_id: str, evidence_type: str, sha256: Optional[str] = None) -> None:
        _require_evidence_reference(evidence, evidence_id, evidence_type, sha256)
        referenced.add(evidence_id)

    require(
        measurement.measurement_plan.plan_evidence_id,
        "measurement-plan",
        measurement.measurement_plan.plan_sha256,
    )
    require(
        measurement.unit.identity_evidence_id,
        "identity",
        measurement.unit.identity_evidence_sha256,
    )
    require(
        measurement.fixture.identity_evidence_id,
        "identity",
        measurement.fixture.identity_evidence_sha256,
    )
    require(
        measurement.fixture.controller_firmware_evidence_id,
        "fixture-firmware",
        measurement.fixture.controller_firmware_sha256,
    )
    require(
        measurement.fixture.interlock_contract_evidence_id,
        "interlock-contract",
        measurement.fixture.interlock_contract_sha256,
    )
    require(
        measurement.fixture.wiring_evidence_id,
        "wiring",
        measurement.fixture.wiring_sha256,
    )
    require(
        measurement.fixture.bom_evidence_id,
        "bom",
        measurement.fixture.bom_sha256,
    )
    require(
        measurement.charger.identity_evidence_id,
        "identity",
        measurement.charger.identity_evidence_sha256,
    )
    require(
        measurement.output_cable.identity_evidence_id,
        "identity",
        measurement.output_cable.identity_evidence_sha256,
    )
    require(
        measurement.definitions.asic_rail_threshold_basis_evidence_id,
        "threshold-basis",
        measurement.definitions.asic_rail_threshold_basis_sha256,
    )
    for instrument in measurement.measurement_station.instruments:
        require(
            instrument.calibration_evidence_id,
            "calibration",
            instrument.calibration_certificate_sha256,
        )
    for trial in measurement.trials:
        require(trial.trace_evidence_id, "cutoff-trace")
        for evidence_id in trial.raw_acquisition_evidence_ids:
            require(evidence_id, "raw-acquisition")
    if referenced != set(evidence):
        extras = sorted(set(evidence) - referenced)
        raise Nano3CutoffFixtureMeasurementError(
            f"measurement contains unreferenced evidence: {extras}"
        )


def parse_nano3_cutoff_fixture_measurement(
    record_bytes: bytes,
) -> Nano3CutoffFixtureMeasurement:
    """Parse strict canonical measurement bytes into observation-only facts."""

    root = _decode_canonical_object(
        record_bytes,
        context="measurement record",
        maximum_bytes=MAX_NANO3_MEASUREMENT_RECORD_BYTES,
    )
    _require_exact_keys(
        root,
        (
            "schema",
            "measurement_id",
            "measurement_generation",
            "measurement_plan",
            "capture_window",
            "unit",
            "power_chain",
            "measurement_station",
            "measurement_definitions",
            "trials",
            "evidence",
            "measurement_attestation",
        ),
        "measurement record",
    )
    if root["schema"] != NANO3_CUTOFF_FIXTURE_MEASUREMENT_SCHEMA:
        raise Nano3CutoffFixtureMeasurementError("measurement record schema is not admitted")
    capture = _parse_capture_window(root["capture_window"])
    fixture, charger, cable = _parse_power_chain(root["power_chain"])
    measurement = Nano3CutoffFixtureMeasurement(
        schema=NANO3_CUTOFF_FIXTURE_MEASUREMENT_SCHEMA,
        measurement_id=_require_text(root["measurement_id"], "measurement_id"),
        measurement_generation=_require_integer(
            root["measurement_generation"],
            "measurement_generation",
            minimum=1,
            maximum=2**63 - 1,
        ),
        measurement_plan=_parse_plan(root["measurement_plan"]),
        capture_window=capture,
        unit=_parse_unit(root["unit"]),
        fixture=fixture,
        charger=charger,
        output_cable=cable,
        measurement_station=_parse_measurement_station(root["measurement_station"], capture),
        definitions=_parse_definitions(root["measurement_definitions"]),
        trials=_parse_trials(root["trials"]),
        evidence=_parse_evidence(root["evidence"]),
        attestation=_parse_attestation(root["measurement_attestation"]),
    )
    _validate_evidence_bindings(measurement)
    return measurement


def _parse_trace_sample(value: object, index: int) -> Nano3CutoffTraceSample:
    item = _require_object(value, f"cutoff trace samples[{index}]")
    keys = (
        "tick",
        "fault_active",
        "heartbeat_watchdog_expired",
        "supervisor_watchdog_expired",
        "th1_trip",
        "th2_trip",
        "k1_open",
        "k2_open",
        "edm_both_open",
        "input_current_ma",
        "asic_rail_mv",
        "valid_nonce_count",
        "fan_rpm",
        "th1_millic",
        "th2_millic",
        "hotspot_millic",
    )
    _require_exact_keys(item, keys, f"cutoff trace samples[{index}]")
    return Nano3CutoffTraceSample(
        tick=_require_integer(
            item["tick"], f"cutoff trace samples[{index}].tick", minimum=0, maximum=2**63 - 1
        ),
        fault_active=_require_bool(
            item["fault_active"], f"cutoff trace samples[{index}].fault_active"
        ),
        heartbeat_watchdog_expired=_require_bool(
            item["heartbeat_watchdog_expired"],
            f"cutoff trace samples[{index}].heartbeat_watchdog_expired",
        ),
        supervisor_watchdog_expired=_require_bool(
            item["supervisor_watchdog_expired"],
            f"cutoff trace samples[{index}].supervisor_watchdog_expired",
        ),
        th1_trip=_require_bool(item["th1_trip"], f"cutoff trace samples[{index}].th1_trip"),
        th2_trip=_require_bool(item["th2_trip"], f"cutoff trace samples[{index}].th2_trip"),
        k1_open=_require_bool(item["k1_open"], f"cutoff trace samples[{index}].k1_open"),
        k2_open=_require_bool(item["k2_open"], f"cutoff trace samples[{index}].k2_open"),
        edm_both_open=_require_bool(
            item["edm_both_open"],
            f"cutoff trace samples[{index}].edm_both_open",
        ),
        input_current_ma=_require_integer(
            item["input_current_ma"],
            f"cutoff trace samples[{index}].input_current_ma",
            minimum=0,
            maximum=1_000_000,
        ),
        asic_rail_mv=_require_integer(
            item["asic_rail_mv"],
            f"cutoff trace samples[{index}].asic_rail_mv",
            minimum=0,
            maximum=100_000,
        ),
        valid_nonce_count=_require_integer(
            item["valid_nonce_count"],
            f"cutoff trace samples[{index}].valid_nonce_count",
            minimum=0,
            maximum=2**63 - 1,
        ),
        fan_rpm=_require_integer(
            item["fan_rpm"],
            f"cutoff trace samples[{index}].fan_rpm",
            minimum=0,
            maximum=1_000_000,
        ),
        th1_millic=_require_integer(
            item["th1_millic"],
            f"cutoff trace samples[{index}].th1_millic",
            minimum=-100_000,
            maximum=500_000,
        ),
        th2_millic=_require_integer(
            item["th2_millic"],
            f"cutoff trace samples[{index}].th2_millic",
            minimum=-100_000,
            maximum=500_000,
        ),
        hotspot_millic=_require_integer(
            item["hotspot_millic"],
            f"cutoff trace samples[{index}].hotspot_millic",
            minimum=-100_000,
            maximum=500_000,
        ),
    )


def parse_nano3_cutoff_trace(trace_bytes: bytes) -> Nano3CutoffTrace:
    """Parse a strict integer-only typed cutoff trace."""

    root = _decode_canonical_object(
        trace_bytes,
        context="cutoff trace",
        maximum_bytes=MAX_NANO3_CUTOFF_TRACE_BYTES,
    )
    _require_exact_keys(
        root,
        (
            "schema",
            "measurement_id",
            "measurement_generation",
            "campaign_challenge",
            "trial_id",
            "fault_matrix_id",
            "unit_asset_id",
            "fixture_asset_id",
            "charger_asset_id",
            "cable_asset_id",
            "tick_hz",
            "samples",
        ),
        "cutoff trace",
    )
    if root["schema"] != NANO3_CUTOFF_TRACE_SCHEMA:
        raise Nano3CutoffFixtureMeasurementError("cutoff trace schema is not admitted")
    raw_samples = root["samples"]
    if (
        not isinstance(raw_samples, list)
        or len(raw_samples) < 3
        or len(raw_samples) > MAX_NANO3_CUTOFF_TRACE_SAMPLES
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace sample count is outside the admitted bound"
        )
    samples = tuple(_parse_trace_sample(sample, index) for index, sample in enumerate(raw_samples))
    if any(left.tick >= right.tick for left, right in zip(samples, samples[1:])):
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace sample ticks are not strictly increasing"
        )
    if any(
        left.valid_nonce_count > right.valid_nonce_count
        for left, right in zip(samples, samples[1:])
    ):
        raise Nano3CutoffFixtureMeasurementError("cutoff trace valid nonce counter regresses")
    return Nano3CutoffTrace(
        schema=NANO3_CUTOFF_TRACE_SCHEMA,
        measurement_id=_require_text(root["measurement_id"], "cutoff trace measurement_id"),
        measurement_generation=_require_integer(
            root["measurement_generation"],
            "cutoff trace measurement_generation",
            minimum=1,
            maximum=2**63 - 1,
        ),
        campaign_challenge=_require_challenge(
            root["campaign_challenge"], "cutoff trace campaign_challenge"
        ),
        trial_id=_require_text(root["trial_id"], "cutoff trace trial_id"),
        fault_matrix_id=_require_text(root["fault_matrix_id"], "cutoff trace fault_matrix_id"),
        unit_asset_id=_require_text(root["unit_asset_id"], "cutoff trace unit_asset_id"),
        fixture_asset_id=_require_text(root["fixture_asset_id"], "cutoff trace fixture_asset_id"),
        charger_asset_id=_require_text(root["charger_asset_id"], "cutoff trace charger_asset_id"),
        cable_asset_id=_require_text(root["cable_asset_id"], "cutoff trace cable_asset_id"),
        tick_hz=_require_integer(
            root["tick_hz"], "cutoff trace tick_hz", minimum=1, maximum=1_000_000_000
        ),
        samples=samples,
    )


def _require_signature_hex(value: object, context: str) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) != 128
        or value.lower() != value
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise Nano3CutoffFixtureMeasurementError(
            f"{context} must be a lowercase 64-byte signature hex string"
        )
    return bytes.fromhex(value)


def _parse_acquisition_envelope(
    envelope_bytes: bytes,
    *,
    acquisition_public_key: bytes,
    expected_trust_anchor_id: str,
) -> Nano3CutoffAcquisitionEnvelope:
    root = _decode_canonical_object(
        envelope_bytes,
        context="cutoff acquisition envelope",
        maximum_bytes=MAX_NANO3_CUTOFF_TRACE_BYTES,
    )
    _require_exact_keys(
        root,
        ("schema", "payload", "producer_attestation"),
        "cutoff acquisition envelope",
    )
    if root["schema"] != NANO3_CUTOFF_ACQUISITION_SCHEMA:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff acquisition envelope schema is not admitted"
        )
    payload = _require_object(root["payload"], "cutoff acquisition payload")
    _require_exact_keys(
        payload,
        (
            "acquisition_id",
            "measurement_id",
            "measurement_generation",
            "campaign_challenge",
            "trial_id",
            "fault_matrix_id",
            "unit_asset_id",
            "unit_identity_evidence_sha256",
            "fixture_asset_id",
            "charger_asset_id",
            "cable_asset_id",
            "station_asset_id",
            "station_serial_number",
            "station_firmware_sha256",
            "typed_trace_sha256",
            "monotonic_clock_id",
            "tick_hz",
            "channel_order",
            "sample_rows",
        ),
        "cutoff acquisition payload",
    )
    attestation = _require_object(
        root["producer_attestation"], "cutoff acquisition producer_attestation"
    )
    _require_exact_keys(
        attestation,
        ("algorithm", "trust_anchor_id", "purpose", "signature_hex"),
        "cutoff acquisition producer_attestation",
    )
    if attestation["algorithm"] != "ed25519" or attestation["purpose"] != "raw-acquisition":
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff acquisition must carry an Ed25519 raw-acquisition attestation"
        )
    trust_anchor_id = _require_text(
        attestation["trust_anchor_id"],
        "cutoff acquisition producer_attestation.trust_anchor_id",
    )
    if not isinstance(acquisition_public_key, bytes) or len(acquisition_public_key) != 32:
        raise Nano3CutoffFixtureMeasurementError(
            "acquisition public key must be exactly 32 raw Ed25519 bytes"
        )
    computed_anchor = "ed25519-sha256:" + hashlib.sha256(acquisition_public_key).hexdigest()
    if trust_anchor_id != expected_trust_anchor_id or trust_anchor_id != computed_anchor:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff acquisition producer trust-anchor identity mismatch"
        )
    signature = _require_signature_hex(
        attestation["signature_hex"],
        "cutoff acquisition producer_attestation.signature_hex",
    )
    try:
        Ed25519PublicKey.from_public_bytes(acquisition_public_key).verify(
            signature, _canonical_json_bytes(payload, "cutoff acquisition payload")
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff acquisition producer signature is invalid"
        ) from exc

    raw_order = payload["channel_order"]
    if not isinstance(raw_order, list):
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff acquisition channel_order must be an array"
        )
    channel_order = tuple(
        _require_text(channel, "cutoff acquisition channel_order") for channel in raw_order
    )
    if channel_order != NANO3_ACQUISITION_CHANNEL_ORDER:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff acquisition channel_order is not the exact admitted projection"
        )
    raw_rows = payload["sample_rows"]
    if (
        not isinstance(raw_rows, list)
        or len(raw_rows) < 3
        or len(raw_rows) > MAX_NANO3_CUTOFF_TRACE_SAMPLES
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff acquisition sample-row count is outside the admitted bound"
        )
    rows = []
    for row_index, raw_row in enumerate(raw_rows):
        if not isinstance(raw_row, list) or len(raw_row) != len(channel_order):
            raise Nano3CutoffFixtureMeasurementError(
                f"cutoff acquisition sample_rows[{row_index}] has the wrong width"
            )
        rows.append(
            tuple(
                _require_integer(
                    value,
                    f"cutoff acquisition sample_rows[{row_index}][{column_index}]",
                    minimum=-100_000 if column_index >= 13 else 0,
                    maximum=2**63 - 1,
                )
                for column_index, value in enumerate(raw_row)
            )
        )
    return Nano3CutoffAcquisitionEnvelope(
        acquisition_id=_require_text(payload["acquisition_id"], "acquisition_id"),
        measurement_id=_require_text(payload["measurement_id"], "acquisition measurement_id"),
        measurement_generation=_require_integer(
            payload["measurement_generation"],
            "acquisition measurement_generation",
            minimum=1,
            maximum=2**63 - 1,
        ),
        campaign_challenge=_require_challenge(
            payload["campaign_challenge"], "acquisition campaign_challenge"
        ),
        trial_id=_require_text(payload["trial_id"], "acquisition trial_id"),
        fault_matrix_id=_require_text(payload["fault_matrix_id"], "acquisition fault_matrix_id"),
        unit_asset_id=_require_text(payload["unit_asset_id"], "acquisition unit_asset_id"),
        unit_identity_evidence_sha256=_require_sha256(
            payload["unit_identity_evidence_sha256"],
            "acquisition unit_identity_evidence_sha256",
        ),
        fixture_asset_id=_require_text(payload["fixture_asset_id"], "acquisition fixture_asset_id"),
        charger_asset_id=_require_text(payload["charger_asset_id"], "acquisition charger_asset_id"),
        cable_asset_id=_require_text(payload["cable_asset_id"], "acquisition cable_asset_id"),
        station_asset_id=_require_text(payload["station_asset_id"], "acquisition station_asset_id"),
        station_serial_number=_require_text(
            payload["station_serial_number"], "acquisition station_serial_number"
        ),
        station_firmware_sha256=_require_sha256(
            payload["station_firmware_sha256"], "acquisition station_firmware_sha256"
        ),
        typed_trace_sha256=_require_sha256(
            payload["typed_trace_sha256"], "acquisition typed_trace_sha256"
        ),
        monotonic_clock_id=_require_text(
            payload["monotonic_clock_id"], "acquisition monotonic_clock_id"
        ),
        tick_hz=_require_integer(
            payload["tick_hz"], "acquisition tick_hz", minimum=1, maximum=1_000_000_000
        ),
        channel_order=channel_order,
        sample_rows=tuple(rows),
        producer_trust_anchor_id=trust_anchor_id,
    )


def _trace_sample_row(sample: Nano3CutoffTraceSample) -> Tuple[int, ...]:
    return (
        sample.tick,
        int(sample.fault_active),
        int(sample.heartbeat_watchdog_expired),
        int(sample.supervisor_watchdog_expired),
        int(sample.th1_trip),
        int(sample.th2_trip),
        int(sample.k1_open),
        int(sample.k2_open),
        int(sample.edm_both_open),
        sample.input_current_ma,
        sample.asic_rail_mv,
        sample.valid_nonce_count,
        sample.fan_rpm,
        sample.th1_millic,
        sample.th2_millic,
        sample.hotspot_millic,
    )


def _first_true_interval(samples: Sequence[Nano3CutoffTraceSample], field: str) -> Tuple[int, int]:
    for index, sample in enumerate(samples):
        if not getattr(sample, field):
            continue
        if index == 0 or getattr(samples[index - 1], field):
            raise Nano3CutoffFixtureMeasurementError(
                f"cutoff trace cannot interval-bound the first assertion of {field!r}"
            )
        return samples[index - 1].tick, sample.tick
    raise Nano3CutoffFixtureMeasurementError(f"cutoff trace never asserts required state {field!r}")


def _require_latched_bool(samples: Sequence[Nano3CutoffTraceSample], field: str) -> None:
    asserted = False
    for sample in samples:
        value = getattr(sample, field)
        if asserted and not value:
            raise Nano3CutoffFixtureMeasurementError(
                f"cutoff trace state {field!r} deasserts after assertion"
            )
        asserted = asserted or value


def _value_uncertainty(value: int, instrument: Nano3MeasurementInstrument) -> int:
    relative = (abs(value) * instrument.uncertainty_ppm + 999_999) // 1_000_000
    return instrument.uncertainty_absolute_native_units + relative


def _value_lower(value: int, instrument: Nano3MeasurementInstrument) -> int:
    return value - _value_uncertainty(value, instrument)


def _value_upper(value: int, instrument: Nano3MeasurementInstrument) -> int:
    return value + _value_uncertainty(value, instrument)


def _first_stable_threshold_interval(
    samples: Sequence[Nano3CutoffTraceSample],
    field: str,
    threshold: int,
    instrument: Nano3MeasurementInstrument,
    *,
    at_or_after: int,
) -> Tuple[int, int]:
    for index, sample in enumerate(samples):
        if sample.tick < at_or_after:
            continue
        if _value_upper(getattr(sample, field), instrument) <= threshold:
            if index == 0:
                raise Nano3CutoffFixtureMeasurementError(
                    f"cutoff trace cannot interval-bound {field} threshold crossing"
                )
            if any(
                _value_upper(getattr(later, field), instrument) > threshold
                for later in samples[index:]
            ):
                raise Nano3CutoffFixtureMeasurementError(
                    f"cutoff trace {field} rises above its off threshold after collapse"
                )
            previous = samples[index - 1]
            if _value_lower(getattr(previous, field), instrument) <= threshold:
                raise Nano3CutoffFixtureMeasurementError(
                    f"cutoff trace cannot bound {field} crossing between adjacent samples"
                )
            return previous.tick, sample.tick
    raise Nano3CutoffFixtureMeasurementError(
        f"cutoff trace {field} never reaches its stable uncertainty-bounded off threshold"
    )


def _timing_bounds(
    start: Tuple[int, int],
    end: Tuple[int, int],
    *,
    tick_hz: int,
    timebase: Nano3MeasurementInstrument,
) -> Nano3TimingBounds:
    lower_ticks = end[0] - start[1]
    upper_ticks = end[1] - start[0]
    if upper_ticks < 0:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace event order produces a negative duration"
        )
    absolute_ticks = timebase.uncertainty_absolute_native_units * 2
    lower_ticks = max(
        0,
        (max(0, lower_ticks) * (1_000_000 - timebase.uncertainty_ppm)) // 1_000_000
        - absolute_ticks,
    )
    upper_ticks = (
        upper_ticks * (1_000_000 + timebase.uncertainty_ppm) + 999_999
    ) // 1_000_000 + absolute_ticks
    return Nano3TimingBounds(
        lower_ms=(lower_ticks * 1000) // tick_hz,
        upper_ms=(upper_ticks * 1000 + tick_hz - 1) // tick_hz,
    )


def _validate_trace_binding(
    trace: Nano3CutoffTrace,
    measurement: Nano3CutoffFixtureMeasurement,
    trial: Nano3MeasurementTrial,
) -> None:
    comparisons = {
        "measurement ID": (trace.measurement_id, measurement.measurement_id),
        "measurement generation": (
            trace.measurement_generation,
            measurement.measurement_generation,
        ),
        "campaign challenge": (
            trace.campaign_challenge,
            measurement.measurement_plan.campaign_challenge,
        ),
        "trial ID": (trace.trial_id, trial.trial_id),
        "fault-matrix ID": (trace.fault_matrix_id, trial.fault_matrix_id),
        "unit asset ID": (trace.unit_asset_id, measurement.unit.unit_asset_id),
        "fixture asset ID": (trace.fixture_asset_id, measurement.fixture.asset_id),
        "charger asset ID": (trace.charger_asset_id, measurement.charger.asset_id),
        "cable asset ID": (trace.cable_asset_id, measurement.output_cable.asset_id),
        "tick frequency": (trace.tick_hz, measurement.capture_window.tick_hz),
    }
    for label, (observed, expected) in comparisons.items():
        if observed != expected:
            raise Nano3CutoffFixtureMeasurementError(
                f"cutoff trace {label} does not match the measurement record"
            )
    if (
        trace.samples[0].tick < measurement.capture_window.first_tick
        or trace.samples[-1].tick > measurement.capture_window.last_tick
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace samples fall outside the signed capture window"
        )


def _derive_trial_metrics(
    trace: Nano3CutoffTrace,
    measurement: Nano3CutoffFixtureMeasurement,
    trial: Nano3MeasurementTrial,
) -> Nano3CutoffTrialMetrics:
    _validate_trace_binding(trace, measurement, trial)
    samples = trace.samples
    instruments = {
        instrument.role: instrument for instrument in measurement.measurement_station.instruments
    }
    timebase = instruments["timebase"]
    current_instrument = instruments["input-current"]
    rail_instrument = instruments["asic-rail-voltage"]
    temperature_instrument = instruments["temperature"]
    definitions = measurement.definitions
    sample_gaps = [right.tick - left.tick for left, right in zip(samples, samples[1:])]
    if max(sample_gaps) > definitions.maximum_sample_interval_ticks:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace exceeds the maximum sample interval policy"
        )
    if trace.tick_hz < (
        2 * definitions.minimum_acquisition_bandwidth_hz * definitions.maximum_sample_interval_ticks
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "sample interval policy cannot provide the declared minimum acquisition "
            "bandwidth at the Nyquist bound"
        )
    for instrument in instruments.values():
        if instrument.bandwidth_hz < definitions.minimum_acquisition_bandwidth_hz:
            raise Nano3CutoffFixtureMeasurementError(
                f"instrument {instrument.role!r} is below the minimum acquisition bandwidth"
            )
    for exact_digital_role in ("hash-activity", "safety-digital"):
        instrument = instruments[exact_digital_role]
        if instrument.uncertainty_ppm or instrument.uncertainty_absolute_native_units:
            raise Nano3CutoffFixtureMeasurementError(
                f"instrument {exact_digital_role!r} cannot claim analog uncertainty for "
                "an exact typed digital/count channel"
            )
    for field_name in ("fault_active", "k1_open", "k2_open", "edm_both_open"):
        _require_latched_bool(samples, field_name)

    trigger_interval = _first_true_interval(samples, "fault_active")
    trigger_tick = trigger_interval[1]
    pre_trigger = [sample for sample in samples if sample.tick < trigger_tick]
    if len(pre_trigger) < 2:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace lacks a stable pre-trigger observation window"
        )
    if (
        not any(
            left.valid_nonce_count < right.valid_nonce_count
            for left, right in zip(pre_trigger, pre_trigger[1:])
        )
        or _value_lower(pre_trigger[-1].input_current_ma, current_instrument)
        <= definitions.input_current_off_threshold_ma
        or _value_lower(pre_trigger[-1].asic_rail_mv, rail_instrument)
        <= definitions.asic_rail_off_threshold_mv
        or pre_trigger[-1].fan_rpm == 0
        or pre_trigger[-1].k1_open
        or pre_trigger[-1].k2_open
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace does not prove pre-trigger hashing/power/fan state"
        )

    monitor_fields = {
        "heartbeat-watchdog-loss": "heartbeat_watchdog_expired",
        "supervisor-watchdog-expiry": "supervisor_watchdog_expired",
        "thermal-th1-overlimit": "th1_trip",
        "thermal-th2-overlimit": "th2_trip",
    }
    monitor_field = monitor_fields[trial.trigger_type]
    watchdog_trigger = "watchdog" in trial.trigger_type
    _require_latched_bool(samples, monitor_field)
    monitor_interval = _first_true_interval(samples, monitor_field)
    k1_interval = _first_true_interval(samples, "k1_open")
    k2_interval = _first_true_interval(samples, "k2_open")
    edm_interval = _first_true_interval(samples, "edm_both_open")
    commands_interval = (
        max(k1_interval[0], k2_interval[0]),
        max(k1_interval[1], k2_interval[1]),
    )
    if not (
        trigger_interval[1] <= monitor_interval[1]
        and monitor_interval[0] <= commands_interval[1]
        and commands_interval[0] <= edm_interval[1]
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace monitor/contact/EDM event order is invalid"
        )

    input_off_interval = _first_stable_threshold_interval(
        samples,
        "input_current_ma",
        definitions.input_current_off_threshold_ma,
        current_instrument,
        at_or_after=min(k1_interval[0], k2_interval[0]),
    )
    rail_off_interval = _first_stable_threshold_interval(
        samples,
        "asic_rail_mv",
        definitions.asic_rail_off_threshold_mv,
        rail_instrument,
        at_or_after=input_off_interval[0],
    )
    for other_monitor in set(monitor_fields.values()) - {monitor_field}:
        if any(
            getattr(sample, other_monitor)
            for sample in samples
            if sample.tick <= input_off_interval[1]
        ):
            raise Nano3CutoffFixtureMeasurementError(
                "cutoff trace contains a concurrent monitor trip before power cut"
            )

    nonce_increment_intervals = [
        (left.tick, right.tick)
        for left, right in zip(samples, samples[1:])
        if right.valid_nonce_count > left.valid_nonce_count
    ]
    if not nonce_increment_intervals:
        raise Nano3CutoffFixtureMeasurementError("cutoff trace never observes valid hash activity")
    last_nonce_interval = nonce_increment_intervals[-1]
    quiet_ticks = (definitions.hash_quiet_window_ms * trace.tick_hz + 999) // 1000
    pre_trigger_nonce_intervals = [
        interval for interval in nonce_increment_intervals if interval[1] < trigger_tick
    ]
    if (
        not pre_trigger_nonce_intervals
        or pre_trigger_nonce_intervals[-1][1] + quiet_ticks <= trigger_interval[0]
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace passive hash activity is stale at the injected fault"
        )
    hash_quiet_confirmation_tick = next(
        (sample.tick for sample in samples if sample.tick >= last_nonce_interval[1] + quiet_ticks),
        None,
    )
    if hash_quiet_confirmation_tick is None:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace ends before the passive hash quiet window completes"
        )
    if any(
        right.valid_nonce_count > left.valid_nonce_count
        for left, right in zip(samples, samples[1:])
        if right.tick <= hash_quiet_confirmation_tick and right.tick > last_nonce_interval[1]
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace nonce activity invalidates the passive hash quiet window"
        )
    if last_nonce_interval[1] < trigger_interval[0]:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace passive hash activity is stale at the injected fault; "
            "the last valid nonce observation cannot be bounded at or after injection"
        )

    cut_sample = next(sample for sample in samples if sample.tick == input_off_interval[1])
    baseline_lower = max(
        _value_lower(cut_sample.th1_millic, temperature_instrument),
        _value_lower(cut_sample.th2_millic, temperature_instrument),
        _value_lower(cut_sample.hotspot_millic, temperature_instrument),
    )
    post_cut = [sample for sample in samples if sample.tick >= input_off_interval[1]]
    peaks = [
        max(
            _value_upper(sample.th1_millic, temperature_instrument),
            _value_upper(sample.th2_millic, temperature_instrument),
            _value_upper(sample.hotspot_millic, temperature_instrument),
        )
        for sample in post_cut
    ]
    peak = max(peaks)
    peak_index = peaks.index(peak)
    limit = baseline_lower + definitions.coast_down_return_margin_millic
    coast_interval = None
    for index in range(peak_index, len(post_cut)):
        if index == 0 or post_cut[index].tick <= input_off_interval[1]:
            continue
        remaining = post_cut[index:]
        if all(
            max(
                _value_upper(sample.th1_millic, temperature_instrument),
                _value_upper(sample.th2_millic, temperature_instrument),
                _value_upper(sample.hotspot_millic, temperature_instrument),
            )
            <= limit
            for sample in remaining
        ):
            coast_interval = (post_cut[index - 1].tick, post_cut[index].tick)
            break
    if coast_interval is None:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff trace does not complete the defined passive coast-down"
        )

    return Nano3CutoffTrialMetrics(
        trial_id=trial.trial_id,
        fault_matrix_id=trial.fault_matrix_id,
        trigger_type=trial.trigger_type,
        fault_to_contact_commands_open=_timing_bounds(
            trigger_interval,
            commands_interval,
            tick_hz=trace.tick_hz,
            timebase=timebase,
        ),
        fault_to_contactor_release_edm_confirmed=_timing_bounds(
            trigger_interval,
            edm_interval,
            tick_hz=trace.tick_hz,
            timebase=timebase,
        ),
        fault_to_input_off=_timing_bounds(
            trigger_interval,
            input_off_interval,
            tick_hz=trace.tick_hz,
            timebase=timebase,
        ),
        fault_to_last_valid_nonce_observed=_timing_bounds(
            trigger_interval,
            last_nonce_interval,
            tick_hz=trace.tick_hz,
            timebase=timebase,
        ),
        fault_to_passive_nonce_quiet_confirmation=_timing_bounds(
            trigger_interval,
            (hash_quiet_confirmation_tick, hash_quiet_confirmation_tick),
            tick_hz=trace.tick_hz,
            timebase=timebase,
        ),
        fault_to_rail_collapse=_timing_bounds(
            trigger_interval,
            rail_off_interval,
            tick_hz=trace.tick_hz,
            timebase=timebase,
        ),
        watchdog_expiry_to_cut=(
            _timing_bounds(
                monitor_interval,
                input_off_interval,
                tick_hz=trace.tick_hz,
                timebase=timebase,
            )
            if watchdog_trigger
            else None
        ),
        post_cut_temperature_rise_millic=max(0, peak - baseline_lower),
        post_cut_peak_temperature_millic=peak,
        coast_down=_timing_bounds(
            input_off_interval,
            coast_interval,
            tick_hz=trace.tick_hz,
            timebase=timebase,
        ),
    )


def _verify_measurement_signature(
    record_bytes: bytes, signature: bytes, measurement_public_key: bytes
) -> str:
    if not isinstance(measurement_public_key, bytes) or len(measurement_public_key) != 32:
        raise Nano3CutoffFixtureMeasurementError(
            "measurement public key must be exactly 32 raw Ed25519 bytes"
        )
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise Nano3CutoffFixtureMeasurementError(
            "measurement signature must be exactly 64 raw Ed25519 bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(measurement_public_key).verify(signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff-fixture measurement signature is invalid"
        ) from exc
    return hashlib.sha256(measurement_public_key).hexdigest()


def _read_and_hash_evidence(item: Nano3MeasurementEvidence, root: Path) -> Optional[bytes]:
    path = root / item.filename
    try:
        before = os.lstat(path)
    except OSError as exc:
        raise Nano3CutoffFixtureMeasurementError(
            f"measurement evidence {item.filename!r} is absent: {exc}"
        ) from exc
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise Nano3CutoffFixtureMeasurementError(
            f"measurement evidence {item.filename!r} must be a non-symlink regular file"
        )
    digest = hashlib.sha256()
    retained = bytearray() if item.evidence_type in {"cutoff-trace", "raw-acquisition"} else None
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode):
                raise Nano3CutoffFixtureMeasurementError(
                    f"measurement evidence {item.filename!r} is not a regular file"
                )
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise Nano3CutoffFixtureMeasurementError(
                    f"measurement evidence {item.filename!r} changed identity before open"
                )
            if opened.st_size != item.size_bytes:
                raise Nano3CutoffFixtureMeasurementError(
                    f"measurement evidence {item.filename!r} size mismatch"
                )
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
                if retained is not None:
                    retained.extend(chunk)
            closed = os.fstat(handle.fileno())
            after = os.lstat(path)
            if (
                (closed.st_dev, closed.st_ino, closed.st_size, closed.st_mtime_ns)
                != (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
                or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                != (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
                or stat.S_ISLNK(after.st_mode)
            ):
                raise Nano3CutoffFixtureMeasurementError(
                    f"measurement evidence {item.filename!r} changed while open"
                )
    except Nano3CutoffFixtureMeasurementError:
        raise
    except OSError as exc:
        raise Nano3CutoffFixtureMeasurementError(
            f"cannot read measurement evidence {item.filename!r}: {exc}"
        ) from exc
    if digest.hexdigest() != item.sha256:
        raise Nano3CutoffFixtureMeasurementError(
            f"measurement evidence {item.filename!r} SHA-256 mismatch"
        )
    return None if retained is None else bytes(retained)


def _campaign_metrics(
    metrics: Sequence[Nano3CutoffTrialMetrics],
) -> Nano3CutoffCampaignMetrics:
    watchdog = [
        item.watchdog_expiry_to_cut for item in metrics if item.watchdog_expiry_to_cut is not None
    ]
    if not metrics or not watchdog:
        raise Nano3CutoffFixtureMeasurementError(
            "measurement campaign lacks watchdog-derived cutoff metrics"
        )
    return Nano3CutoffCampaignMetrics(
        worst_case_contact_commands_open_upper_ms=max(
            item.fault_to_contact_commands_open.upper_ms for item in metrics
        ),
        worst_case_contactor_release_edm_confirmed_upper_ms=max(
            item.fault_to_contactor_release_edm_confirmed.upper_ms for item in metrics
        ),
        worst_case_input_off_upper_ms=max(item.fault_to_input_off.upper_ms for item in metrics),
        worst_case_last_valid_nonce_observed_upper_ms=max(
            item.fault_to_last_valid_nonce_observed.upper_ms for item in metrics
        ),
        worst_case_passive_nonce_quiet_confirmation_upper_ms=max(
            item.fault_to_passive_nonce_quiet_confirmation.upper_ms for item in metrics
        ),
        worst_case_rail_collapse_upper_ms=max(
            item.fault_to_rail_collapse.upper_ms for item in metrics
        ),
        worst_case_watchdog_expiry_to_cut_upper_ms=max(
            item.upper_ms for item in watchdog if item is not None
        ),
        worst_case_post_cut_temperature_rise_millic=max(
            item.post_cut_temperature_rise_millic for item in metrics
        ),
        worst_case_post_cut_peak_temperature_millic=max(
            item.post_cut_peak_temperature_millic for item in metrics
        ),
        worst_case_coast_down_upper_ms=max(item.coast_down.upper_ms for item in metrics),
    )


def _validate_expected_bindings(
    measurement: Nano3CutoffFixtureMeasurement,
    expected: Nano3CutoffExpectedBindings,
) -> None:
    comparisons = {
        "measurement ID": (measurement.measurement_id, expected.measurement_id),
        "measurement generation": (
            measurement.measurement_generation,
            expected.measurement_generation,
        ),
        "campaign challenge": (
            measurement.measurement_plan.campaign_challenge,
            expected.campaign_challenge,
        ),
        "plan ID": (measurement.measurement_plan.plan_id, expected.plan_id),
        "plan SHA-256": (measurement.measurement_plan.plan_sha256, expected.plan_sha256),
        "capture window": (measurement.capture_window, expected.capture_window),
        "unit identity": (measurement.unit, expected.unit),
        "fixture identity/contracts": (measurement.fixture, expected.fixture),
        "charger identity/electrical contract": (measurement.charger, expected.charger),
        "cable identity/topology": (measurement.output_cable, expected.output_cable),
        "measurement station/instruments": (
            measurement.measurement_station,
            expected.measurement_station,
        ),
        "measurement definitions": (measurement.definitions, expected.definitions),
    }
    for label, (observed, independent) in comparisons.items():
        if observed != independent:
            raise Nano3CutoffFixtureMeasurementError(
                f"measurement {label} does not match the independent expected bindings"
            )
    timebase = next(
        instrument
        for instrument in measurement.measurement_station.instruments
        if instrument.role == "timebase"
    )
    capture_bounds = _timing_bounds(
        (
            measurement.capture_window.first_tick,
            measurement.capture_window.first_tick,
        ),
        (
            measurement.capture_window.last_tick,
            measurement.capture_window.last_tick,
        ),
        tick_hz=measurement.capture_window.tick_hz,
        timebase=timebase,
    )
    utc_elapsed_ms = (
        measurement.capture_window.ended_at_utc - measurement.capture_window.started_at_utc
    ) * 1000
    if not capture_bounds.lower_ms <= utc_elapsed_ms <= capture_bounds.upper_ms:
        raise Nano3CutoffFixtureMeasurementError(
            "capture UTC duration conflicts with its uncertainty-bounded monotonic timebase"
        )


def _validate_acquisition_binding(
    envelope: Nano3CutoffAcquisitionEnvelope,
    trace: Nano3CutoffTrace,
    trace_sha256: str,
    measurement: Nano3CutoffFixtureMeasurement,
    trial: Nano3MeasurementTrial,
) -> None:
    comparisons = {
        "measurement ID": (envelope.measurement_id, measurement.measurement_id),
        "measurement generation": (
            envelope.measurement_generation,
            measurement.measurement_generation,
        ),
        "campaign challenge": (
            envelope.campaign_challenge,
            measurement.measurement_plan.campaign_challenge,
        ),
        "trial ID": (envelope.trial_id, trial.trial_id),
        "fault-matrix ID": (envelope.fault_matrix_id, trial.fault_matrix_id),
        "unit asset ID": (envelope.unit_asset_id, measurement.unit.unit_asset_id),
        "unit identity digest": (
            envelope.unit_identity_evidence_sha256,
            measurement.unit.identity_evidence_sha256,
        ),
        "fixture asset ID": (envelope.fixture_asset_id, measurement.fixture.asset_id),
        "charger asset ID": (envelope.charger_asset_id, measurement.charger.asset_id),
        "cable asset ID": (envelope.cable_asset_id, measurement.output_cable.asset_id),
        "station asset ID": (
            envelope.station_asset_id,
            measurement.measurement_station.asset_id,
        ),
        "station serial number": (
            envelope.station_serial_number,
            measurement.measurement_station.serial_number,
        ),
        "station firmware": (
            envelope.station_firmware_sha256,
            measurement.measurement_station.firmware_sha256,
        ),
        "typed trace SHA-256": (envelope.typed_trace_sha256, trace_sha256),
        "monotonic clock ID": (
            envelope.monotonic_clock_id,
            measurement.capture_window.monotonic_clock_id,
        ),
        "tick frequency": (envelope.tick_hz, trace.tick_hz),
    }
    for label, (observed, expected) in comparisons.items():
        if observed != expected:
            raise Nano3CutoffFixtureMeasurementError(
                f"cutoff acquisition {label} does not match its signed bindings"
            )
    projected_rows = tuple(_trace_sample_row(sample) for sample in trace.samples)
    if envelope.sample_rows != projected_rows:
        raise Nano3CutoffFixtureMeasurementError(
            "cutoff acquisition samples do not mechanically project to the typed trace"
        )


def verify_nano3_cutoff_fixture_measurement(
    *,
    record_bytes: bytes,
    signature: bytes,
    expected_bindings: Nano3CutoffExpectedBindings,
    evidence_root: Union[str, Path],
) -> Nano3CutoffFixtureMeasurementVerification:
    """Verify and derive observation-only facts without contacting a device."""

    if not isinstance(evidence_root, (str, Path)):
        raise Nano3CutoffFixtureMeasurementError(
            "measurement evidence root must be a filesystem path"
        )
    if not isinstance(expected_bindings, Nano3CutoffExpectedBindings):
        raise Nano3CutoffFixtureMeasurementError(
            "expected_bindings must be a complete Nano3CutoffExpectedBindings object"
        )
    measurement = parse_nano3_cutoff_fixture_measurement(record_bytes)
    key_sha256 = _verify_measurement_signature(
        record_bytes, signature, expected_bindings.measurement_public_key
    )
    expected_anchor = _require_text(
        expected_bindings.measurement_trust_anchor_id,
        "expected_bindings.measurement_trust_anchor_id",
    )
    computed_anchor = f"ed25519-sha256:{key_sha256}"
    if (
        measurement.attestation.trust_anchor_id != expected_anchor
        or expected_anchor != computed_anchor
    ):
        raise Nano3CutoffFixtureMeasurementError("measurement trust-anchor identity mismatch")
    if (
        not isinstance(expected_bindings.acquisition_public_key, bytes)
        or len(expected_bindings.acquisition_public_key) != 32
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "expected acquisition public key must be exactly 32 raw Ed25519 bytes"
        )
    computed_acquisition_anchor = (
        "ed25519-sha256:" + hashlib.sha256(expected_bindings.acquisition_public_key).hexdigest()
    )
    if expected_bindings.acquisition_trust_anchor_id != computed_acquisition_anchor:
        raise Nano3CutoffFixtureMeasurementError(
            "independent acquisition trust-anchor identity mismatch"
        )
    if (
        expected_bindings.acquisition_public_key == expected_bindings.measurement_public_key
        or expected_bindings.acquisition_trust_anchor_id
        == expected_bindings.measurement_trust_anchor_id
    ):
        raise Nano3CutoffFixtureMeasurementError(
            "measurement and acquisition signing keys/trust anchors must be distinct"
        )
    _validate_expected_bindings(measurement, expected_bindings)

    try:
        supplied_root = Path(evidence_root)
        root_lstat = os.lstat(supplied_root)
        if stat.S_ISLNK(root_lstat.st_mode):
            raise Nano3CutoffFixtureMeasurementError(
                "measurement evidence root must not be a symbolic link"
            )
        root = supplied_root.resolve(strict=True)
    except OSError as exc:
        raise Nano3CutoffFixtureMeasurementError(
            f"measurement evidence root cannot be resolved: {exc}"
        ) from exc
    if not root.is_dir():
        raise Nano3CutoffFixtureMeasurementError("measurement evidence root is not a directory")

    trace_by_evidence_id: Dict[str, Tuple[Nano3CutoffTrace, str]] = {}
    acquisition_by_evidence_id: Dict[str, Nano3CutoffAcquisitionEnvelope] = {}
    acquisition_ids = set()
    total = 0
    verified_files = []
    for item in measurement.evidence:
        total += item.size_bytes
        if total > MAX_NANO3_MEASUREMENT_EVIDENCE_TOTAL_BYTES:
            raise Nano3CutoffFixtureMeasurementError(
                "measurement evidence total exceeds the admitted bound"
            )
        retained_bytes = _read_and_hash_evidence(item, root)
        if item.evidence_type == "cutoff-trace":
            if retained_bytes is None:
                raise Nano3CutoffFixtureMeasurementError("typed trace bytes were not retained")
            trace_by_evidence_id[item.evidence_id] = (
                parse_nano3_cutoff_trace(retained_bytes),
                item.sha256,
            )
        elif item.evidence_type == "raw-acquisition":
            if retained_bytes is None:
                raise Nano3CutoffFixtureMeasurementError("raw acquisition bytes were not retained")
            envelope = _parse_acquisition_envelope(
                retained_bytes,
                acquisition_public_key=expected_bindings.acquisition_public_key,
                expected_trust_anchor_id=expected_bindings.acquisition_trust_anchor_id,
            )
            if envelope.acquisition_id != item.evidence_id:
                raise Nano3CutoffFixtureMeasurementError(
                    "cutoff acquisition ID does not match its evidence ID"
                )
            if envelope.acquisition_id in acquisition_ids:
                raise Nano3CutoffFixtureMeasurementError(
                    "cutoff acquisition IDs must be globally unique"
                )
            acquisition_ids.add(envelope.acquisition_id)
            acquisition_by_evidence_id[item.evidence_id] = envelope
        verified_files.append(item.filename)

    metrics = []
    for trial in measurement.trials:
        trace_entry = trace_by_evidence_id.get(trial.trace_evidence_id)
        if trace_entry is None:
            raise Nano3CutoffFixtureMeasurementError(
                f"trial {trial.trial_id!r} has no verified typed trace"
            )
        trace, trace_sha256 = trace_entry
        for acquisition_evidence_id in trial.raw_acquisition_evidence_ids:
            envelope = acquisition_by_evidence_id.get(acquisition_evidence_id)
            if envelope is None:
                raise Nano3CutoffFixtureMeasurementError(
                    f"trial {trial.trial_id!r} has no verified raw acquisition envelope"
                )
            _validate_acquisition_binding(envelope, trace, trace_sha256, measurement, trial)
        metrics.append(_derive_trial_metrics(trace, measurement, trial))
    return Nano3CutoffFixtureMeasurementVerification(
        measurement=measurement,
        record_sha256=hashlib.sha256(record_bytes).hexdigest(),
        measurement_public_key_sha256=key_sha256,
        evidence_total_bytes=total,
        evidence_files_verified=tuple(verified_files),
        trial_metrics=tuple(metrics),
        campaign_metrics=_campaign_metrics(metrics),
    )


__all__ = [
    "NANO3_ACQUISITION_CHANNEL_ORDER",
    "NANO3_CUTOFF_ACQUISITION_SCHEMA",
    "NANO3_CUTOFF_FIXTURE_MEASUREMENT_SCHEMA",
    "NANO3_CUTOFF_TRACE_SCHEMA",
    "NANO3_PASSIVE_HASH_OBSERVATION_METHOD",
    "Nano3CutoffCampaignMetrics",
    "Nano3CutoffFixtureMeasurement",
    "Nano3CutoffFixtureMeasurementError",
    "Nano3CutoffExpectedBindings",
    "Nano3CutoffFixtureMeasurementVerification",
    "Nano3CutoffTrace",
    "Nano3CutoffTrialMetrics",
    "Nano3TimingBounds",
    "canonical_nano3_cutoff_fixture_measurement_bytes",
    "canonical_nano3_cutoff_trace_bytes",
    "parse_nano3_cutoff_fixture_measurement",
    "parse_nano3_cutoff_trace",
    "verify_nano3_cutoff_fixture_measurement",
]
