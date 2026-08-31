# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
from __future__ import annotations

import hashlib
import inspect
import json
import os
import stat
from dataclasses import replace
from pathlib import Path
from typing import Callable, Optional

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core.nano3_cutoff_fixture_measurement import (
    NANO3_CUTOFF_FIXTURE_MEASUREMENT_SCHEMA,
    NANO3_CUTOFF_ACQUISITION_SCHEMA,
    NANO3_CUTOFF_TRACE_SCHEMA,
    NANO3_ACQUISITION_CHANNEL_ORDER,
    Nano3CutoffExpectedBindings,
    Nano3CutoffFixtureMeasurementError,
    Nano3CutoffFixtureMeasurementVerification,
    canonical_nano3_cutoff_fixture_measurement_bytes,
    canonical_nano3_cutoff_trace_bytes,
    parse_nano3_cutoff_fixture_measurement,
    parse_nano3_cutoff_trace,
    verify_nano3_cutoff_fixture_measurement,
)


TEST_PRIVATE_SEED = bytes.fromhex("1f" * 32)
ACQUISITION_PRIVATE_SEED = bytes.fromhex("2f" * 32)
CHALLENGE = "a1" * 32
UNIT_ASSET_ID = "DC-N3-UNIT-0001"
FIXTURE_ASSET_ID = "DC-N3-ILK-0001"
CHARGER_ASSET_ID = "DC-N3-PD-0001"
CABLE_ASSET_ID = "DC-N3-CABLE-0001"


def _test_private_key() -> Ed25519PrivateKey:
    # Deterministic test-only material; no production or persistent key is made.
    return Ed25519PrivateKey.from_private_bytes(TEST_PRIVATE_SEED)


def _public_key() -> bytes:
    return (
        _test_private_key()
        .public_key()
        .public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    )


def _anchor_id() -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public_key()).hexdigest()


def _acquisition_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(ACQUISITION_PRIVATE_SEED)


def _acquisition_public_key() -> bytes:
    return (
        _acquisition_private_key()
        .public_key()
        .public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    )


def _acquisition_anchor_id() -> str:
    return "ed25519-sha256:" + hashlib.sha256(_acquisition_public_key()).hexdigest()


def _canonical(value: dict) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("ascii")


def _sample(tick: int, trigger_type: str) -> dict:
    if tick <= 1_350:
        temperatures = (60_000, 59_000, 60_000)
    elif tick < 1_600:
        temperatures = (61_000, 60_000, 61_000)
    elif tick < 2_000:
        temperatures = (63_000, 62_000, 63_000)
    elif tick < 3_000:
        temperatures = (65_000, 64_000, 65_000)
    elif tick < 4_000:
        temperatures = (62_000, 61_000, 62_000)
    elif tick < 5_000:
        temperatures = (60_500, 60_000, 60_500)
    else:
        temperatures = (60_000, 59_000, 60_000)
    if tick < 500:
        nonce_count = 0
    elif tick < 900:
        nonce_count = 1
    elif tick < 1_100:
        nonce_count = 2
    else:
        nonce_count = 3
    return {
        "tick": tick,
        "fault_active": tick >= 1_000,
        "heartbeat_watchdog_expired": (trigger_type == "heartbeat-watchdog-loss" and tick >= 1_200),
        "supervisor_watchdog_expired": (
            trigger_type == "supervisor-watchdog-expiry" and tick >= 1_200
        ),
        "th1_trip": trigger_type == "thermal-th1-overlimit" and tick >= 1_200,
        "th2_trip": trigger_type == "thermal-th2-overlimit" and tick >= 1_200,
        "k1_open": tick >= 1_250,
        "k2_open": tick >= 1_300,
        "edm_both_open": tick >= 1_300,
        "input_current_ma": 0 if tick >= 1_350 else 3_000,
        "asic_rail_mv": 0 if tick >= 1_400 else 5_000,
        "valid_nonce_count": nonce_count,
        "fan_rpm": 0 if tick >= 1_350 else 3_000,
        "th1_millic": temperatures[0],
        "th2_millic": temperatures[1],
        "hotspot_millic": temperatures[2],
    }


def _trace(trial_id: str, fault_id: str, trigger_type: str) -> dict:
    ticks = sorted(set(range(0, 5_001, 100)) | {1_250, 1_350})
    return {
        "schema": NANO3_CUTOFF_TRACE_SCHEMA,
        "measurement_id": "nano3-cutoff-campaign-0001",
        "measurement_generation": 1,
        "campaign_challenge": CHALLENGE,
        "trial_id": trial_id,
        "fault_matrix_id": fault_id,
        "unit_asset_id": UNIT_ASSET_ID,
        "fixture_asset_id": FIXTURE_ASSET_ID,
        "charger_asset_id": CHARGER_ASSET_ID,
        "cable_asset_id": CABLE_ASSET_ID,
        "tick_hz": 1_000,
        "samples": [_sample(tick, trigger_type) for tick in ticks],
    }


def _acquisition_envelope(
    trace: dict,
    *,
    trace_sha256: str,
    unit_identity_sha256: str,
    station_firmware_sha256: str,
) -> bytes:
    rows = []
    for sample in trace["samples"]:
        rows.append(
            [
                int(sample[channel]) if isinstance(sample[channel], bool) else sample[channel]
                for channel in NANO3_ACQUISITION_CHANNEL_ORDER
            ]
        )
    payload = {
        "acquisition_id": f"acquisition-{trace['trial_id']}",
        "measurement_id": trace["measurement_id"],
        "measurement_generation": trace["measurement_generation"],
        "campaign_challenge": trace["campaign_challenge"],
        "trial_id": trace["trial_id"],
        "fault_matrix_id": trace["fault_matrix_id"],
        "unit_asset_id": trace["unit_asset_id"],
        "unit_identity_evidence_sha256": unit_identity_sha256,
        "fixture_asset_id": trace["fixture_asset_id"],
        "charger_asset_id": trace["charger_asset_id"],
        "cable_asset_id": trace["cable_asset_id"],
        "station_asset_id": "DC-N3-DAQ-0001",
        "station_serial_number": "DAQ-SERIAL-0001",
        "station_firmware_sha256": station_firmware_sha256,
        "typed_trace_sha256": trace_sha256,
        "monotonic_clock_id": "DAQ-MONOTONIC-1KHZ",
        "tick_hz": trace["tick_hz"],
        "channel_order": list(NANO3_ACQUISITION_CHANNEL_ORDER),
        "sample_rows": rows,
    }
    return _canonical(
        {
            "schema": NANO3_CUTOFF_ACQUISITION_SCHEMA,
            "payload": payload,
            "producer_attestation": {
                "algorithm": "ed25519",
                "trust_anchor_id": _acquisition_anchor_id(),
                "purpose": "raw-acquisition",
                "signature_hex": _acquisition_private_key().sign(_canonical(payload)).hex(),
            },
        }
    )


def _write_evidence(
    root: Path,
    evidence: list[dict],
    evidence_id: str,
    evidence_type: str,
    filename: str,
    content: bytes,
) -> str:
    (root / filename).write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    evidence.append(
        {
            "evidence_type": evidence_type,
            "evidence_id": evidence_id,
            "filename": filename,
            "sha256": digest,
            "size_bytes": len(content),
        }
    )
    return digest


def _fixture_record(tmp_path: Path, *, topology: str = "detachable") -> dict:
    evidence: list[dict] = []

    plan_sha = _write_evidence(
        tmp_path,
        evidence,
        "plan-0001",
        "measurement-plan",
        "measurement-plan.txt",
        b"reviewed Nano 3 cutoff plan revision 1\n",
    )
    unit_identity_sha = _write_evidence(
        tmp_path,
        evidence,
        "unit-identity-0001",
        "identity",
        "unit-identity.txt",
        b"asset tag and manufacturer label photos\n",
    )
    fixture_identity_sha = _write_evidence(
        tmp_path,
        evidence,
        "fixture-identity-0001",
        "identity",
        "fixture-identity.txt",
        b"fixture asset label and controlled drawing identity\n",
    )
    charger_identity_sha = _write_evidence(
        tmp_path,
        evidence,
        "charger-identity-0001",
        "identity",
        "charger-identity.txt",
        b"charger nameplate and listing correlation\n",
    )
    cable_identity_sha = _write_evidence(
        tmp_path,
        evidence,
        "cable-identity-0001",
        "identity",
        "cable-identity.txt",
        b"controlled cable or captive lead identity\n",
    )
    fixture_firmware_sha = _write_evidence(
        tmp_path,
        evidence,
        "fixture-firmware-0001",
        "fixture-firmware",
        "fixture-firmware.bin",
        b"fixture-controller-firmware-revision-1",
    )
    interlock_sha = _write_evidence(
        tmp_path,
        evidence,
        "interlock-contract-0001",
        "interlock-contract",
        "interlock-contract.json",
        b'{"controlled":"interlock-contract-r1"}',
    )
    wiring_sha = _write_evidence(
        tmp_path,
        evidence,
        "wiring-0001",
        "wiring",
        "wiring.txt",
        b"reviewed dual-channel wiring revision 1\n",
    )
    bom_sha = _write_evidence(
        tmp_path,
        evidence,
        "bom-0001",
        "bom",
        "bom.csv",
        b"ref,controlled part\nK1,exact contactor\n",
    )
    calibration_sha = _write_evidence(
        tmp_path,
        evidence,
        "calibration-0001",
        "calibration",
        "calibration.txt",
        b"traceable calibration bundle for all named instruments\n",
    )
    threshold_sha = _write_evidence(
        tmp_path,
        evidence,
        "rail-threshold-0001",
        "threshold-basis",
        "rail-threshold.txt",
        b"reviewed regulator off threshold at TP-ASIC-RAIL-1\n",
    )
    station_firmware_sha = hashlib.sha256(b"DAQ firmware r1").hexdigest()

    trial_specs = [
        ("ctl-01-001", "CTL-01", "supervisor-watchdog-expiry"),
        ("hb-01-001", "HB-01", "heartbeat-watchdog-loss"),
        ("th-01-001", "TH-01", "thermal-th1-overlimit"),
        ("th-02-001", "TH-02", "thermal-th2-overlimit"),
    ]
    trials = []
    for trial_id, fault_id, trigger_type in trial_specs:
        trace = _trace(trial_id, fault_id, trigger_type)
        trace_bytes = canonical_nano3_cutoff_trace_bytes(trace)
        trace_evidence_id = f"trace-{trial_id}"
        trace_sha = _write_evidence(
            tmp_path,
            evidence,
            trace_evidence_id,
            "cutoff-trace",
            f"{trial_id}.trace.json",
            trace_bytes,
        )
        acquisition_evidence_id = f"acquisition-{trial_id}"
        _write_evidence(
            tmp_path,
            evidence,
            acquisition_evidence_id,
            "raw-acquisition",
            f"{trial_id}.acquisition.json",
            _acquisition_envelope(
                trace,
                trace_sha256=trace_sha,
                unit_identity_sha256=unit_identity_sha,
                station_firmware_sha256=station_firmware_sha,
            ),
        )
        trials.append(
            {
                "trial_id": trial_id,
                "fault_matrix_id": fault_id,
                "trigger_type": trigger_type,
                "trace_evidence_id": trace_evidence_id,
                "raw_acquisition_evidence_ids": [acquisition_evidence_id],
            }
        )

    instruments = []
    for role in sorted(
        {
            "asic-rail-voltage",
            "hash-activity",
            "input-current",
            "safety-digital",
            "temperature",
            "timebase",
        }
    ):
        instruments.append(
            {
                "role": role,
                "asset_id": f"DAQ-{role.upper()}",
                "serial_number": f"SERIAL-{role.upper()}",
                "firmware_sha256": None,
                "calibration_evidence_id": "calibration-0001",
                "calibration_certificate_sha256": calibration_sha,
                "calibration_valid_from_utc": 1_700_000_000,
                "calibration_valid_until_utc": 1_900_000_000,
                "uncertainty_ppm": (
                    1_000
                    if role in {"asic-rail-voltage", "input-current", "temperature", "timebase"}
                    else 0
                ),
                "uncertainty_absolute_native_units": (
                    5
                    if role in {"asic-rail-voltage", "input-current"}
                    else 100
                    if role == "temperature"
                    else 1
                    if role == "timebase"
                    else 0
                ),
                "bandwidth_hz": 100,
            }
        )

    if topology == "detachable":
        manufacturer_serial: Optional[str] = "CABLE-SERIAL-0001"
        e_marker: Optional[str] = hashlib.sha256(b"raw e-marker VDO").hexdigest()
        parent: Optional[str] = None
    else:
        manufacturer_serial = None
        e_marker = None
        parent = CHARGER_ASSET_ID

    evidence.sort(
        key=lambda item: (
            item["evidence_type"],
            item["evidence_id"],
            item["filename"],
        )
    )
    return {
        "schema": NANO3_CUTOFF_FIXTURE_MEASUREMENT_SCHEMA,
        "measurement_id": "nano3-cutoff-campaign-0001",
        "measurement_generation": 1,
        "measurement_plan": {
            "plan_id": "nano3-cutoff-plan-r1",
            "plan_sha256": plan_sha,
            "plan_evidence_id": "plan-0001",
            "campaign_challenge": CHALLENGE,
        },
        "capture_window": {
            "started_at_utc": 1_800_000_000,
            "ended_at_utc": 1_800_000_006,
            "monotonic_clock_id": "DAQ-MONOTONIC-1KHZ",
            "tick_hz": 1_000,
            "first_tick": 0,
            "last_tick": 6_000,
        },
        "unit": {
            "model": "nano3",
            "model_profile_revision": "nano3-profile-r1",
            "hardware_revision": "NANO3-HW-R1",
            "unit_asset_id": UNIT_ASSET_ID,
            "manufacturer_serial": "CANAAN-N3-SERIAL-0001",
            "identity_method": "asset-tag-plus-manufacturer-label",
            "identity_evidence_id": "unit-identity-0001",
            "identity_evidence_sha256": unit_identity_sha,
        },
        "power_chain": {
            "fixture": {
                "asset_id": FIXTURE_ASSET_ID,
                "serial_number": "ILK-SERIAL-0001",
                "hardware_revision": "ILK-HW-R1",
                "identity_evidence_id": "fixture-identity-0001",
                "identity_evidence_sha256": fixture_identity_sha,
                "controller_firmware_sha256": fixture_firmware_sha,
                "controller_firmware_evidence_id": "fixture-firmware-0001",
                "interlock_contract_sha256": interlock_sha,
                "interlock_contract_evidence_id": "interlock-contract-0001",
                "wiring_sha256": wiring_sha,
                "wiring_evidence_id": "wiring-0001",
                "bom_sha256": bom_sha,
                "bom_evidence_id": "bom-0001",
            },
            "charger": {
                "asset_id": CHARGER_ASSET_ID,
                "manufacturer": "Plugable",
                "model": "PS-EPR-140C1",
                "serial_number": "CHARGER-SERIAL-0001",
                "regional_variant": "NORTH-AMERICA-TYPE-B",
                "input_nameplate": "100-240 VAC 50-60 HZ",
                "qualified_output_voltage_mv": 28_000,
                "qualified_output_current_ma": 5_000,
                "identity_evidence_id": "charger-identity-0001",
                "identity_evidence_sha256": charger_identity_sha,
            },
            "output_cable": {
                "asset_id": CABLE_ASSET_ID,
                "manufacturer": "Plugable" if topology == "detachable" else "Canaan",
                "model": "USB4-240W-1M" if topology == "detachable" else "TP14A1-LEAD",
                "topology": topology,
                "manufacturer_serial": manufacturer_serial,
                "e_marker_vdo_sha256": e_marker,
                "integral_lead_parent_charger_asset_id": parent,
                "rated_voltage_mv": 48_000,
                "rated_current_ma": 5_000,
                "length_mm": 1_000,
                "identity_evidence_id": "cable-identity-0001",
                "identity_evidence_sha256": cable_identity_sha,
            },
        },
        "measurement_station": {
            "asset_id": "DC-N3-DAQ-0001",
            "serial_number": "DAQ-SERIAL-0001",
            "firmware_sha256": station_firmware_sha,
            "independently_powered_timebase": True,
            "instruments": instruments,
        },
        "measurement_definitions": {
            "asic_rail_probe_point_id": "TP-ASIC-RAIL-1",
            "asic_rail_off_threshold_mv": 100,
            "asic_rail_threshold_basis_evidence_id": "rail-threshold-0001",
            "asic_rail_threshold_basis_sha256": threshold_sha,
            "input_current_off_threshold_ma": 10,
            "hash_observation_method": "passive-validated-nonce-stream",
            "hash_quiet_window_ms": 500,
            "coast_down_return_margin_millic": 500,
            "maximum_sample_interval_ticks": 100,
            "minimum_acquisition_bandwidth_hz": 5,
        },
        "trials": trials,
        "evidence": evidence,
        "measurement_attestation": {
            "algorithm": "ed25519",
            "trust_anchor_id": _anchor_id(),
            "detached": True,
            "purpose": "observation-only",
        },
    }


def _bytes(record: dict) -> bytes:
    return canonical_nano3_cutoff_fixture_measurement_bytes(record)


def _expected_bindings(record: dict) -> Nano3CutoffExpectedBindings:
    measurement = parse_nano3_cutoff_fixture_measurement(_bytes(record))
    return Nano3CutoffExpectedBindings(
        measurement_public_key=_public_key(),
        measurement_trust_anchor_id=_anchor_id(),
        acquisition_public_key=_acquisition_public_key(),
        acquisition_trust_anchor_id=_acquisition_anchor_id(),
        measurement_id=measurement.measurement_id,
        measurement_generation=measurement.measurement_generation,
        campaign_challenge=measurement.measurement_plan.campaign_challenge,
        plan_id=measurement.measurement_plan.plan_id,
        plan_sha256=measurement.measurement_plan.plan_sha256,
        capture_window=measurement.capture_window,
        unit=measurement.unit,
        fixture=measurement.fixture,
        charger=measurement.charger,
        output_cable=measurement.output_cable,
        measurement_station=measurement.measurement_station,
        definitions=measurement.definitions,
    )


def _verify(
    tmp_path: Path,
    record: dict,
    *,
    expected_bindings: Optional[Nano3CutoffExpectedBindings] = None,
):
    record_bytes = _bytes(record)
    return verify_nano3_cutoff_fixture_measurement(
        record_bytes=record_bytes,
        signature=_test_private_key().sign(record_bytes),
        expected_bindings=expected_bindings or _expected_bindings(record),
        evidence_root=tmp_path,
    )


def _rewrite_trace(
    tmp_path: Path,
    record: dict,
    trial_index: int,
    mutate: Callable[[dict], None],
    *,
    rewrite_acquisition: bool = True,
) -> None:
    evidence_id = record["trials"][trial_index]["trace_evidence_id"]
    evidence = next(item for item in record["evidence"] if item["evidence_id"] == evidence_id)
    path = tmp_path / evidence["filename"]
    trace = json.loads(path.read_text(encoding="ascii"))
    mutate(trace)
    data = canonical_nano3_cutoff_trace_bytes(trace)
    path.write_bytes(data)
    evidence["sha256"] = hashlib.sha256(data).hexdigest()
    evidence["size_bytes"] = len(data)
    if rewrite_acquisition:
        acquisition_id = record["trials"][trial_index]["raw_acquisition_evidence_ids"][0]
        acquisition_evidence = next(
            item for item in record["evidence"] if item["evidence_id"] == acquisition_id
        )
        acquisition_data = _acquisition_envelope(
            trace,
            trace_sha256=evidence["sha256"],
            unit_identity_sha256=record["unit"]["identity_evidence_sha256"],
            station_firmware_sha256=record["measurement_station"]["firmware_sha256"],
        )
        (tmp_path / acquisition_evidence["filename"]).write_bytes(acquisition_data)
        acquisition_evidence["sha256"] = hashlib.sha256(acquisition_data).hexdigest()
        acquisition_evidence["size_bytes"] = len(acquisition_data)


def test_signed_measurement_derives_metrics_and_never_authorizes(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)
    result = _verify(tmp_path, record)

    assert not hasattr(result, "signature_verified")
    assert result.measurement_origin == "caller-supplied-signed-offline-acquisition"
    assert result.device_contact == "none"
    assert result.exact_unit_cryptographically_proven is False
    assert result.physical_measurements_proven is False
    assert result.authorizes_destructive_flash is False
    assert result.native_tx_authorized is False
    assert result.native_energization_authorized is False
    assert len(result.trial_metrics) == 4
    assert result.campaign_metrics.worst_case_contact_commands_open_upper_ms == 403
    assert result.campaign_metrics.worst_case_contactor_release_edm_confirmed_upper_ms == 403
    assert result.campaign_metrics.worst_case_input_off_upper_ms == 453
    assert result.campaign_metrics.worst_case_last_valid_nonce_observed_upper_ms == 203
    assert result.campaign_metrics.worst_case_passive_nonce_quiet_confirmation_upper_ms == 703
    assert result.campaign_metrics.worst_case_rail_collapse_upper_ms == 503
    assert result.campaign_metrics.worst_case_watchdog_expiry_to_cut_upper_ms == 253
    assert result.campaign_metrics.worst_case_post_cut_temperature_rise_millic == 5_325
    assert result.campaign_metrics.worst_case_post_cut_peak_temperature_millic == 65_165
    assert result.campaign_metrics.worst_case_coast_down_upper_ms == 3_706


def test_verification_result_fixed_claims_are_not_constructor_inputs() -> None:
    parameters = set(inspect.signature(Nano3CutoffFixtureMeasurementVerification).parameters)
    assert {
        "measurement_origin",
        "device_contact",
        "exact_unit_cryptographically_proven",
        "physical_measurements_proven",
        "authorizes_destructive_flash",
        "native_tx_authorized",
        "native_energization_authorized",
    }.isdisjoint(parameters)


def test_measurement_and_acquisition_signing_authorities_must_be_distinct(
    tmp_path: Path,
) -> None:
    record = _fixture_record(tmp_path)
    expected = _expected_bindings(record)
    collapsed = replace(
        expected,
        acquisition_public_key=expected.measurement_public_key,
        acquisition_trust_anchor_id=expected.measurement_trust_anchor_id,
    )
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="must be distinct"):
        _verify(tmp_path, record, expected_bindings=collapsed)


def test_complete_independent_expected_bindings_reject_identity_swap(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)
    expected = _expected_bindings(record)
    swapped_unit = replace(expected.unit, hardware_revision="NANO3-HW-R2")
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="unit identity"):
        _verify(
            tmp_path,
            record,
            expected_bindings=replace(expected, unit=swapped_unit),
        )

    swapped_fixture = replace(expected.fixture, serial_number="ILK-SERIAL-9999")
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="fixture identity/contracts"):
        _verify(
            tmp_path,
            record,
            expected_bindings=replace(expected, fixture=swapped_fixture),
        )

    record = _fixture_record(tmp_path)
    acquisition_id = record["trials"][0]["raw_acquisition_evidence_ids"][0]
    evidence = next(item for item in record["evidence"] if item["evidence_id"] == acquisition_id)
    path = tmp_path / evidence["filename"]
    envelope = json.loads(path.read_text(encoding="ascii"))
    envelope["payload"]["unit_asset_id"] = "DC-N3-UNIT-9999"
    envelope["producer_attestation"]["signature_hex"] = (
        _acquisition_private_key().sign(_canonical(envelope["payload"])).hex()
    )
    data = _canonical(envelope)
    path.write_bytes(data)
    evidence["sha256"] = hashlib.sha256(data).hexdigest()
    evidence["size_bytes"] = len(data)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="unit asset ID"):
        _verify(tmp_path, record)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda expected: replace(expected, plan_id="nano3-cutoff-plan-r2"), "plan ID"),
        (
            lambda expected: replace(
                expected,
                capture_window=replace(
                    expected.capture_window, monotonic_clock_id="DAQ-MONOTONIC-2KHZ"
                ),
            ),
            "capture window",
        ),
        (
            lambda expected: replace(
                expected,
                fixture=replace(expected.fixture, controller_firmware_sha256="ab" * 32),
            ),
            "fixture identity/contracts",
        ),
        (
            lambda expected: replace(
                expected,
                charger=replace(expected.charger, model="PS-EPR-OTHER"),
            ),
            "charger identity/electrical contract",
        ),
        (
            lambda expected: replace(
                expected,
                output_cable=replace(expected.output_cable, e_marker_vdo_sha256="ac" * 32),
            ),
            "cable identity/topology",
        ),
        (
            lambda expected: replace(
                expected,
                measurement_station=replace(
                    expected.measurement_station,
                    instruments=(
                        replace(
                            expected.measurement_station.instruments[0],
                            calibration_certificate_sha256="ad" * 32,
                        ),
                        *expected.measurement_station.instruments[1:],
                    ),
                ),
            ),
            "measurement station/instruments",
        ),
        (
            lambda expected: replace(
                expected,
                definitions=replace(expected.definitions, maximum_sample_interval_ticks=99),
            ),
            "measurement definitions",
        ),
    ],
)
def test_complete_expected_bindings_cover_every_measurement_domain(
    tmp_path: Path,
    mutate: Callable[[Nano3CutoffExpectedBindings], Nano3CutoffExpectedBindings],
    message: str,
) -> None:
    record = _fixture_record(tmp_path)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match=message):
        _verify(
            tmp_path,
            record,
            expected_bindings=mutate(_expected_bindings(record)),
        )


def test_real_ed25519_signature_and_key_identity_fail_closed(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)
    data = _bytes(record)
    signature = bytearray(_test_private_key().sign(data))
    signature[0] ^= 1
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="signature is invalid"):
        verify_nano3_cutoff_fixture_measurement(
            record_bytes=data,
            signature=bytes(signature),
            expected_bindings=_expected_bindings(record),
            evidence_root=tmp_path,
        )


def test_record_duplicate_unknown_noncanonical_and_float_are_rejected(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)
    encoded = _bytes(record)
    duplicated = encoded.replace(
        b'"schema":"dcent.nano3.cutoff-fixture-measurement.v1"',
        b'"schema":"dcent.nano3.cutoff-fixture-measurement.v1","schema":"x"',
        1,
    )
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="repeats JSON key"):
        parse_nano3_cutoff_fixture_measurement(duplicated)

    record["release_authorized"] = True
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="extra"):
        parse_nano3_cutoff_fixture_measurement(_bytes(record))
    record.pop("release_authorized")

    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="not in canonical"):
        parse_nano3_cutoff_fixture_measurement(encoded.replace(b'":1,', b'": 1,', 1))
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="non-integer"):
        parse_nano3_cutoff_fixture_measurement(
            encoded.replace(b'"measurement_generation":1', b'"measurement_generation":1.0')
        )


def test_plan_calibration_and_evidence_bindings_are_hashed(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)
    record["measurement_plan"]["plan_sha256"] = "ab" * 32
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="SHA-256 does not match"):
        parse_nano3_cutoff_fixture_measurement(_bytes(record))

    record = _fixture_record(tmp_path)
    record["measurement_station"]["instruments"][0]["calibration_valid_until_utc"] = (
        record["capture_window"]["ended_at_utc"] - 1
    )
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="does not cover capture"):
        parse_nano3_cutoff_fixture_measurement(_bytes(record))

    record = _fixture_record(tmp_path)
    record["measurement_station"]["instruments"].pop()
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="missing required"):
        parse_nano3_cutoff_fixture_measurement(_bytes(record))


def test_detachable_and_captive_cable_identity_are_conditional(tmp_path: Path) -> None:
    detachable = _fixture_record(tmp_path, topology="detachable")
    assert (
        parse_nano3_cutoff_fixture_measurement(_bytes(detachable)).output_cable.e_marker_vdo_sha256
        is not None
    )
    detachable["power_chain"]["output_cable"]["manufacturer_serial"] = None
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="manufacturer serial"):
        parse_nano3_cutoff_fixture_measurement(_bytes(detachable))

    captive = _fixture_record(tmp_path, topology="captive")
    parsed = parse_nano3_cutoff_fixture_measurement(_bytes(captive))
    assert parsed.output_cable.e_marker_vdo_sha256 is None
    assert parsed.output_cable.integral_lead_parent_charger_asset_id == CHARGER_ASSET_ID
    captive["power_chain"]["output_cable"]["integral_lead_parent_charger_asset_id"] = (
        "DC-N3-PD-9999"
    )
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="exact charger asset"):
        parse_nano3_cutoff_fixture_measurement(_bytes(captive))


def test_all_required_trigger_types_and_fault_ids_are_required(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)
    record["trials"] = record["trials"][1:]
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="missing required trigger"):
        parse_nano3_cutoff_fixture_measurement(_bytes(record))

    record = _fixture_record(tmp_path)
    record["trials"][0]["fault_matrix_id"] = "CTL-02"
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="exact fault-matrix"):
        parse_nano3_cutoff_fixture_measurement(_bytes(record))


def test_trace_rejects_noninteger_samples_tick_regression_and_nonce_regression() -> None:
    trace = _trace("hb-01-001", "HB-01", "heartbeat-watchdog-loss")
    data = canonical_nano3_cutoff_trace_bytes(trace)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="non-integer"):
        parse_nano3_cutoff_trace(
            data.replace(b'"input_current_ma":3000', b'"input_current_ma":3000.0', 1)
        )

    trace["samples"][2]["tick"] = trace["samples"][1]["tick"]
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="strictly increasing"):
        parse_nano3_cutoff_trace(canonical_nano3_cutoff_trace_bytes(trace))

    trace = _trace("hb-01-001", "HB-01", "heartbeat-watchdog-loss")
    trace["samples"][-1]["valid_nonce_count"] = 1
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="counter regresses"):
        parse_nano3_cutoff_trace(canonical_nano3_cutoff_trace_bytes(trace))


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda trace: trace.__setitem__("campaign_challenge", "b5" * 32),
            "campaign challenge",
        ),
        (
            lambda trace: trace.__setitem__("unit_asset_id", "DC-N3-UNIT-9999"),
            "unit asset ID",
        ),
        (
            lambda trace: next(
                sample for sample in trace["samples"] if sample["tick"] == 1_350
            ).__setitem__("k1_open", False),
            "deasserts after assertion",
        ),
        (
            lambda trace: trace["samples"][-1].__setitem__("asic_rail_mv", 5_000),
            "rises above its off threshold",
        ),
    ],
)
def test_trace_binding_latching_and_stable_collapse_fail_closed(
    tmp_path: Path, mutate: Callable[[dict], None], message: str
) -> None:
    record = _fixture_record(tmp_path)
    _rewrite_trace(tmp_path, record, 0, mutate)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match=message):
        _verify(tmp_path, record)


def test_trace_requires_pretrigger_hashing_and_complete_quiet_window(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)

    def remove_pretrigger_hash(trace: dict) -> None:
        for sample in trace["samples"]:
            sample["valid_nonce_count"] = 0

    _rewrite_trace(tmp_path, record, 0, remove_pretrigger_hash)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="pre-trigger"):
        _verify(tmp_path, record)

    record = _fixture_record(tmp_path)

    def make_pretrigger_hash_stale(trace: dict) -> None:
        for sample in trace["samples"]:
            sample["valid_nonce_count"] = 0 if sample["tick"] < 500 else 1

    _rewrite_trace(tmp_path, record, 0, make_pretrigger_hash_stale)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="stale at the injected fault"):
        _verify(tmp_path, record)

    record = _fixture_record(tmp_path)
    record["measurement_definitions"]["hash_quiet_window_ms"] = 10_000
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="quiet window"):
        _verify(tmp_path, record)


def test_trace_rejects_concurrent_monitor_trip_before_cut(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)

    def add_concurrent_thermal_trip(trace: dict) -> None:
        for sample in trace["samples"]:
            if sample["tick"] >= 1_200:
                sample["th1_trip"] = True

    _rewrite_trace(tmp_path, record, 0, add_concurrent_thermal_trip)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="concurrent monitor trip"):
        _verify(tmp_path, record)


def test_trace_requires_completed_coast_down(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)

    def keep_hot(trace: dict) -> None:
        for sample in trace["samples"][-3:]:
            sample["th1_millic"] = 70_000
            sample["hotspot_millic"] = 70_000

    _rewrite_trace(tmp_path, record, 0, keep_hot)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="coast-down"):
        _verify(tmp_path, record)


def test_sparse_trace_and_bandwidth_policy_fail_closed(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)
    record["measurement_definitions"]["maximum_sample_interval_ticks"] = 50
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="maximum sample interval"):
        _verify(tmp_path, record)

    record = _fixture_record(tmp_path)
    record["measurement_definitions"]["minimum_acquisition_bandwidth_hz"] = 6
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="acquisition bandwidth"):
        _verify(tmp_path, record)


def test_uncertainty_prevents_false_threshold_and_thermal_claims(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)

    def make_rail_ambiguous(trace: dict) -> None:
        for sample in trace["samples"]:
            if sample["tick"] >= 1_400:
                sample["asic_rail_mv"] = 99

    _rewrite_trace(tmp_path, record, 0, make_rail_ambiguous)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="uncertainty-bounded"):
        _verify(tmp_path, record)

    record = _fixture_record(tmp_path)
    result = _verify(tmp_path, record)
    assert result.trial_metrics[0].post_cut_peak_temperature_millic == 65_165
    assert result.trial_metrics[0].post_cut_temperature_rise_millic == 5_325

    record = _fixture_record(tmp_path)
    record["capture_window"]["ended_at_utc"] += 1
    for instrument in record["measurement_station"]["instruments"]:
        instrument["calibration_valid_until_utc"] += 1
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="monotonic timebase"):
        _verify(tmp_path, record)


def test_raw_acquisition_is_mandatory_signed_and_mechanically_bound(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)
    record["trials"][0]["raw_acquisition_evidence_ids"] = []
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="non-empty array"):
        parse_nano3_cutoff_fixture_measurement(_bytes(record))

    record = _fixture_record(tmp_path)
    _rewrite_trace(
        tmp_path,
        record,
        0,
        lambda trace: trace["samples"][8].__setitem__("fan_rpm", 2_999),
        rewrite_acquisition=False,
    )
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="typed trace SHA-256"):
        _verify(tmp_path, record)

    record = _fixture_record(tmp_path)
    acquisition_id = record["trials"][0]["raw_acquisition_evidence_ids"][0]
    evidence = next(item for item in record["evidence"] if item["evidence_id"] == acquisition_id)
    path = tmp_path / evidence["filename"]
    envelope = json.loads(path.read_text(encoding="ascii"))
    signature = envelope["producer_attestation"]["signature_hex"]
    envelope["producer_attestation"]["signature_hex"] = (
        "0" if signature[0] != "0" else "1"
    ) + signature[1:]
    data = _canonical(envelope)
    path.write_bytes(data)
    evidence["sha256"] = hashlib.sha256(data).hexdigest()
    evidence["size_bytes"] = len(data)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="producer signature"):
        _verify(tmp_path, record)


def test_contactor_release_uses_edm_confirmation_not_commands(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)

    def delay_edm(trace: dict) -> None:
        for sample in trace["samples"]:
            sample["edm_both_open"] = sample["tick"] >= 1_400

    _rewrite_trace(tmp_path, record, 0, delay_edm)
    result = _verify(tmp_path, record)
    metric = result.trial_metrics[0]
    assert metric.fault_to_contact_commands_open.upper_ms == 403
    assert metric.fault_to_contactor_release_edm_confirmed.upper_ms == 503


def test_evidence_symlink_is_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record = _fixture_record(tmp_path)
    evidence = record["evidence"][0]
    path = tmp_path / evidence["filename"]
    target = tmp_path / "symlink-target.bin"
    target.write_bytes(path.read_bytes())
    path.unlink()
    try:
        path.symlink_to(target)
    except OSError:
        path.write_bytes(target.read_bytes())
        real_lstat = os.lstat

        def report_evidence_as_symlink(candidate: object) -> os.stat_result:
            result = real_lstat(candidate)
            if Path(candidate) == path:
                return os.stat_result((stat.S_IFLNK | 0o777, *tuple(result)[1:]))
            return result

        monkeypatch.setattr(os, "lstat", report_evidence_as_symlink)
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="non-symlink"):
        _verify(tmp_path, record)


def test_missing_tampered_extra_and_escaping_evidence_fail_closed(tmp_path: Path) -> None:
    record = _fixture_record(tmp_path)
    first = record["evidence"][0]
    (tmp_path / first["filename"]).write_bytes(b"tampered")
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="size mismatch|SHA-256"):
        _verify(tmp_path, record)

    record = _fixture_record(tmp_path)
    record["evidence"].append(
        {
            "evidence_type": "raw-acquisition",
            "evidence_id": "extra-waveform",
            "filename": "extra.bin",
            "sha256": hashlib.sha256(b"extra").hexdigest(),
            "size_bytes": 5,
        }
    )
    record["evidence"].sort(
        key=lambda item: (item["evidence_type"], item["evidence_id"], item["filename"])
    )
    (tmp_path / "extra.bin").write_bytes(b"extra")
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="unreferenced evidence"):
        parse_nano3_cutoff_fixture_measurement(_bytes(record))

    record = _fixture_record(tmp_path)
    record["evidence"][0]["filename"] = "../escape.bin"
    record["evidence"].sort(
        key=lambda item: (item["evidence_type"], item["evidence_id"], item["filename"])
    )
    with pytest.raises(Nano3CutoffFixtureMeasurementError, match="portable evidence"):
        parse_nano3_cutoff_fixture_measurement(_bytes(record))


def test_module_surface_is_observation_only() -> None:
    import dcent_toolbox.core.nano3_cutoff_fixture_measurement as module

    public_functions = {
        name
        for name, value in vars(module).items()
        if inspect.isfunction(value)
        and value.__module__ == module.__name__
        and not name.startswith("_")
    }
    assert public_functions == {
        "canonical_nano3_cutoff_fixture_measurement_bytes",
        "canonical_nano3_cutoff_trace_bytes",
        "parse_nano3_cutoff_fixture_measurement",
        "parse_nano3_cutoff_trace",
        "verify_nano3_cutoff_fixture_measurement",
    }
    source = inspect.getsource(module)
    for banned in (
        "def arm_",
        "def energize",
        "def transmit",
        "def capture",
        "import socket",
        "import serial",
        "import usb",
        "private_bytes",
    ):
        assert banned not in source
