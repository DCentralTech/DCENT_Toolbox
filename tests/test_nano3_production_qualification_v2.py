# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for Nano 3 production-safety qualification v2."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Dict

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_production_qualification_v2 as q2


NOW = 2_000_000_000
MEASUREMENT_KEY = Ed25519PrivateKey.from_private_bytes(bytes([61]) * 32)
SAFETY_KEY = Ed25519PrivateKey.from_private_bytes(bytes([62]) * 32)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _key_id(key: Ed25519PrivateKey) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _expected() -> q2.Nano3ProductionQualificationV2ExpectedBindings:
    measurement = q2.Nano3QualificationV2MeasurementSummary(
        q2.NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_SCHEMA,
        _sha("measurement-record"),
        _sha("acquisition-envelope"),
        _sha("cutoff-trace-set"),
        _sha("fault-matrix"),
        _sha("calibration-manifest"),
        _sha("charger-qualification"),
        _sha("cable-qualification"),
        _sha("thermal-soak"),
        _sha("factory-restore"),
        _sha("evidence-manifest"),
        q2.NANO3_PRODUCTION_QUALIFICATION_V2_TOPOLOGY,
        1_200,
        80,
        250,
        300,
        1_100,
        20_000,
        12_000,
        140_000,
        125_000,
        NOW - 10,
    )
    return q2.Nano3ProductionQualificationV2ExpectedBindings(
        qualification_id="00000000-0000-4000-8000-000000000301",
        record_generation=2,
        trust=q2.Nano3QualificationV2Trust(
            _sha("erase-trust-profile"),
            _key_id(SAFETY_KEY),
            _key_id(MEASUREMENT_KEY),
        ),
        target=q2.Nano3QualificationV2Target(
            "canaan",
            "nano3",
            "nano3-profile-r1",
            "nano3-rev-a",
        ),
        power_chain=q2.Nano3QualificationV2PowerChain(
            "fixture-r3-a",
            "station-r3",
            "controller-r3",
            _sha("controller-firmware"),
            "charger-r3-a",
            _sha("charger-identity"),
            "cable-r3-a",
            _sha("cable-identity"),
        ),
        operating_envelope=q2.Nano3QualificationV2OperatingEnvelope(
            1_500,
            90_000,
            110_000,
            1_000,
        ),
        measurement=measurement,
        approval=q2.Nano3QualificationV2Approval(
            q2.NANO3_PRODUCTION_QUALIFICATION_V2_SCOPE,
            True,
            NOW - 5,
            NOW + 3_600,
        ),
    )


def _raw(
    expected: q2.Nano3ProductionQualificationV2ExpectedBindings | None = None,
    *,
    measurement_key: Ed25519PrivateKey = MEASUREMENT_KEY,
) -> bytes:
    expected = expected or _expected()
    measurement_bytes = q2.canonical_nano3_production_qualification_v2_measurement_bytes(
        expected.measurement
    )
    return q2.build_nano3_production_qualification_v2(
        expected_bindings=expected,
        measurement_signature=measurement_key.sign(measurement_bytes),
        measurement_public_key=_public(measurement_key),
    )


def _verify(
    expected: q2.Nano3ProductionQualificationV2ExpectedBindings | None = None,
    *,
    raw: bytes | None = None,
    signature: bytes | None = None,
    public_key: bytes | None = None,
    now: int = NOW,
) -> q2.Nano3ProductionQualificationV2Verification:
    expected = expected or _expected()
    raw = raw or _raw(expected)
    return q2.verify_nano3_production_qualification_v2(
        record_bytes=raw,
        signature=signature or SAFETY_KEY.sign(raw),
        safety_public_key=public_key or _public(SAFETY_KEY),
        expected_bindings=expected,
        verification_time_utc=now,
    )


def _object(raw: bytes) -> Dict[str, object]:
    value = json.loads(raw.decode("ascii"))
    assert isinstance(value, dict)
    return value


def _encode(value: Dict[str, object]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def test_valid_record_verifies_both_roles_but_not_physical_qualification() -> None:
    result = _verify()
    assert result.safety_signature_verified is True
    assert result.measurement_signature_verified is True
    assert result.exact_expected_bindings_verified is True
    assert result.independent_roles_verified is True
    assert result.conservative_envelope_verified is True
    assert result.physical_qualification_proven is False
    assert result.evidence_files_reverified is False
    assert result.calibration_proven is False
    assert result.trusted_time_proven is False
    assert result.authorizes_device_contact is False
    assert result.authorizes_erase is False
    assert result.authorizes_mutation is False
    assert result.authorizes_native_tx is False
    assert result.authorizes_energization is False


def test_builder_and_measurement_summary_are_deterministic() -> None:
    assert _raw() == _raw()
    result = _verify()
    measurement = q2.canonical_nano3_production_qualification_v2_measurement_bytes(
        _expected().measurement
    )
    assert result.measurement_summary_sha256 == hashlib.sha256(measurement).hexdigest()


@pytest.mark.parametrize(
    ("field", "value"),
    (
        ("worst_case_contactor_release_ms", 1_201),
        ("worst_case_hash_stop_ms", 1_201),
        ("worst_case_rail_collapse_ms", 1_201),
        ("worst_case_watchdog_expiry_to_cut_ms", 1_201),
        ("worst_case_post_cut_temperature_rise_millic", 20_001),
        ("worst_case_post_cut_peak_temperature_millic", 140_001),
        ("maximum_safe_cutoff_ms", 1_501),
    ),
)
def test_conservative_measured_bounds_fail_closed(field: str, value: int) -> None:
    expected = _expected()
    changed = replace(expected, measurement=replace(expected.measurement, **{field: value}))
    with pytest.raises(q2.Nano3ProductionQualificationV2Error):
        _raw(changed)


def test_operating_envelope_and_approval_are_bounded() -> None:
    expected = _expected()
    for changed in (
        replace(
            expected,
            operating_envelope=replace(expected.operating_envelope, heartbeat_timeout_ms=1_501),
        ),
        replace(
            expected,
            operating_envelope=replace(
                expected.operating_envelope,
                maximum_inlet_temperature_millic=120_000,
            ),
        ),
        replace(
            expected,
            approval=replace(
                expected.approval,
                valid_until_utc=expected.approval.valid_from_utc
                + q2.NANO3_PRODUCTION_QUALIFICATION_V2_MAX_VALIDITY_SECONDS
                + 1,
            ),
        ),
    ):
        with pytest.raises(q2.Nano3ProductionQualificationV2Error):
            _raw(changed)


def test_measurement_and_safety_keys_must_be_distinct() -> None:
    expected = _expected()
    trust = replace(
        expected.trust,
        safety_authority_key_id=expected.trust.measurement_authority_key_id,
    )
    with pytest.raises(q2.Nano3ProductionQualificationV2Error, match="distinct"):
        _raw(replace(expected, trust=trust))


def test_wrong_measurement_key_and_outer_signature_fail() -> None:
    wrong = Ed25519PrivateKey.from_private_bytes(bytes([63]) * 32)
    raw = _raw(measurement_key=wrong)
    with pytest.raises(q2.Nano3ProductionQualificationV2Error, match="measurement authority key ID"):
        _verify(raw=raw, signature=SAFETY_KEY.sign(raw))
    valid = _raw()
    with pytest.raises(q2.Nano3ProductionQualificationV2Error, match="safety authority detached"):
        _verify(raw=valid, signature=wrong.sign(valid))


def test_independent_expected_binding_mismatch_fails() -> None:
    expected = _expected()
    changed = replace(
        expected,
        power_chain=replace(expected.power_chain, charger_asset_id="charger-other"),
    )
    raw = _raw(expected)
    with pytest.raises(q2.Nano3ProductionQualificationV2Error, match="independent expected"):
        _verify(changed, raw=raw, signature=SAFETY_KEY.sign(raw))


def test_validity_is_half_open() -> None:
    expected = _expected()
    _verify(expected, now=expected.approval.valid_from_utc)
    with pytest.raises(q2.Nano3ProductionQualificationV2Error, match="not valid"):
        _verify(expected, now=expected.approval.valid_until_utc)


def test_parser_rejects_schema_generation_scope_topology_and_false_approval() -> None:
    mutations = (
        ("schema", "dcent.nano3.production-safety-qualification.v1"),
        ("record_generation", 1),
    )
    for field, value in mutations:
        record = _object(_raw())
        record[field] = value
        with pytest.raises(q2.Nano3ProductionQualificationV2Error):
            q2.parse_nano3_production_qualification_v2(_encode(record))
    for section, field, value in (
        ("approval", "scope", "nano3-native-production"),
        ("approval", "destructive_flash_under_interlock_authorized", False),
        ("measurement", "topology", "single-relay"),
    ):
        record = _object(_raw())
        nested = record[section]
        assert isinstance(nested, dict)
        nested[field] = value
        with pytest.raises(q2.Nano3ProductionQualificationV2Error):
            q2.parse_nano3_production_qualification_v2(_encode(record))


def test_parser_rejects_duplicate_float_unicode_depth_and_unknown_key() -> None:
    raw = _raw()
    duplicate = raw.replace(b'{"approval":', b'{"schema":"x","approval":', 1)
    with pytest.raises(q2.Nano3ProductionQualificationV2Error):
        q2.parse_nano3_production_qualification_v2(duplicate)
    with pytest.raises(q2.Nano3ProductionQualificationV2Error):
        q2.parse_nano3_production_qualification_v2(
            raw.replace(b'"minimum_fan_rpm":1500', b'"minimum_fan_rpm":15.0')
        )
    with pytest.raises(q2.Nano3ProductionQualificationV2Error):
        q2.parse_nano3_production_qualification_v2(
            raw.replace(b"charger-r3-a", "chárger-r3-a".encode())
        )
    deep = b'{"a":' * 15 + b"0" + b"}" * 15
    with pytest.raises(q2.Nano3ProductionQualificationV2Error, match="nesting"):
        q2.parse_nano3_production_qualification_v2(deep)
    record = _object(raw)
    record["extra"] = True
    with pytest.raises(q2.Nano3ProductionQualificationV2Error, match="keys differ"):
        q2.parse_nano3_production_qualification_v2(_encode(record))


@pytest.mark.parametrize("public_key", (b"\x01" + b"\0" * 31, b"\0" * 32))
def test_small_order_safety_keys_are_rejected(public_key: bytes) -> None:
    expected = _expected()
    key_id = "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()
    changed = replace(
        expected,
        trust=replace(expected.trust, safety_authority_key_id=key_id),
    )
    raw = _raw(changed)
    with pytest.raises(q2.Nano3ProductionQualificationV2Error, match="small-order"):
        _verify(changed, raw=raw, signature=b"\0" * 64, public_key=public_key)


def test_noncanonical_safety_signature_scalar_is_rejected() -> None:
    raw = _raw()
    signature = b"\0" * 32 + q2._ED25519_SUBGROUP_ORDER.to_bytes(32, "little")
    with pytest.raises(q2.Nano3ProductionQualificationV2Error, match="non-canonical"):
        _verify(raw=raw, signature=signature)
