# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for signed Nano 3 fresh-safety acquisition v2."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Dict

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_fresh_safety as fs


NOW = 2_000_000_000
MEASUREMENT_KEY = Ed25519PrivateKey.from_private_bytes(bytes([41]) * 32)
ACQUISITION_KEY = Ed25519PrivateKey.from_private_bytes(bytes([42]) * 32)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _key_id(key: Ed25519PrivateKey) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _expected() -> fs.Nano3FixtureFreshSafetyExpectedBindings:
    return fs.Nano3FixtureFreshSafetyExpectedBindings(
        acquisition_id="00000000-0000-4000-8000-000000000101",
        trust=fs.Nano3FreshSafetyTrust("nano3-fixture-erase-trust-v2", "r1", _sha("trust")),
        fixture=fs.Nano3FreshSafetyFixture(
            "fixture-r3-a",
            "station-r3",
            "controller-r3",
            _sha("controller-firmware"),
            _key_id(MEASUREMENT_KEY),
            _key_id(ACQUISITION_KEY),
        ),
        session=fs.Nano3FreshSafetySession(
            "00000000-0000-4000-8000-000000000102",
            "00000000-0000-4000-8000-000000000103",
            _sha("host-challenge"),
            _sha("operation-nonce"),
        ),
        bindings=fs.Nano3FreshSafetyBindings(
            _sha("first-usb"),
            _sha("live-fingerprint"),
            _sha("contact-readiness"),
            _sha("cutoff-qualification"),
            _sha("threshold-profile"),
            _sha("anti-swap"),
            _sha("topology"),
        ),
        isolation=fs.Nano3FreshSafetyIsolation(
            True, True, True, True, True, True, True, True, True
        ),
        measurement=fs.Nano3FreshSafetyMeasurement(
            fs.NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_SCHEMA,
            "00000000-0000-4000-8000-000000000104",
            20,
            10,
            fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_RAIL_MV,
            1,
            2,
            fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_CURRENT_MA,
            25_000,
            26_000,
            24_000,
            1_000,
            fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_TEMP_MILLIC,
            NOW,
            NOW,
        ),
        timing=fs.Nano3FreshSafetyTiming(NOW, NOW, NOW + 3),
    )


def _raw(
    expected: fs.Nano3FixtureFreshSafetyExpectedBindings | None = None,
    *,
    measurement_key: Ed25519PrivateKey = MEASUREMENT_KEY,
) -> bytes:
    expected = expected or _expected()
    measurement_bytes = fs.canonical_nano3_fixture_fresh_safety_measurement_bytes(
        expected.measurement
    )
    return fs.build_nano3_fixture_fresh_safety_acquisition(
        expected_bindings=expected,
        measurement_signature=measurement_key.sign(measurement_bytes),
        measurement_public_key=_public(measurement_key),
    )


def _verify(
    expected: fs.Nano3FixtureFreshSafetyExpectedBindings | None = None,
    *,
    raw: bytes | None = None,
    signature: bytes | None = None,
    public_key: bytes | None = None,
    now: int = NOW + 1,
) -> fs.Nano3FixtureFreshSafetyVerification:
    expected = expected or _expected()
    raw = raw or _raw(expected)
    return fs.verify_nano3_fixture_fresh_safety_acquisition(
        record_bytes=raw,
        signature=signature or ACQUISITION_KEY.sign(raw),
        acquisition_public_key=public_key or _public(ACQUISITION_KEY),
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


def test_valid_record_verifies_both_roles_but_grants_no_physical_authority() -> None:
    result = _verify()
    assert result.acquisition_signature_verified is True
    assert result.measurement_signature_verified is True
    assert result.independent_signer_roles_verified is True
    assert result.conservative_limits_attested is True
    assert result.interlocks_open_attested is True
    assert result.physical_state_proven is False
    assert result.sensor_calibration_proven is False
    assert result.trusted_time_proven is False
    assert result.authorizes_device_contact is False
    assert result.authorizes_erase is False
    assert result.authorizes_mutation is False
    assert result.authorizes_native_tx is False
    assert result.authorizes_energization is False
    assert result.device_contact == "none"


def test_builder_is_deterministic_and_measurement_digest_is_exact() -> None:
    first = _raw()
    second = _raw()
    assert first == second
    result = _verify(raw=first)
    expected_measurement = fs.canonical_nano3_fixture_fresh_safety_measurement_bytes(
        _expected().measurement
    )
    assert result.measurement_sha256 == hashlib.sha256(expected_measurement).hexdigest()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("rail_mv", 91),
        ("rail_current_ma", 9),
        ("fixture_temp_millic", 59_001),
        ("charger_temp_millic", 59_001),
        ("cable_temp_millic", 59_001),
        ("max_safe_rail_mv", 101),
        ("max_safe_current_ma", 11),
        ("max_safe_temp_millic", 60_001),
    ],
)
def test_conservative_limits_and_policy_thresholds_fail_closed(
    field: str, value: int
) -> None:
    expected = _expected()
    expected = replace(expected, measurement=replace(expected.measurement, **{field: value}))
    with pytest.raises(fs.Nano3FixtureFreshSafetyError):
        _raw(expected)


@pytest.mark.parametrize("field", tuple(fs.Nano3FreshSafetyIsolation.__dataclass_fields__))
def test_every_interlock_and_watchdog_claim_is_required(field: str) -> None:
    expected = _expected()
    expected = replace(expected, isolation=replace(expected.isolation, **{field: False}))
    with pytest.raises(fs.Nano3FixtureFreshSafetyError):
        _raw(expected)


def test_measurement_and_acquisition_keys_must_be_distinct() -> None:
    expected = _expected()
    fixture = replace(expected.fixture, acquisition_key_id=expected.fixture.measurement_key_id)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError):
        _raw(replace(expected, fixture=fixture))


def test_wrong_measurement_key_fails_even_when_outer_record_is_resigned() -> None:
    wrong_key = Ed25519PrivateKey.from_private_bytes(bytes([43]) * 32)
    raw = _raw(measurement_key=wrong_key)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="measurement key ID"):
        _verify(raw=raw, signature=ACQUISITION_KEY.sign(raw))


def test_tampered_measurement_signature_fails_with_valid_outer_signature() -> None:
    value = _object(_raw())
    proof = value["measurement_proof"]
    assert isinstance(proof, dict)
    proof["signature_hex"] = "00" * 64
    raw = _encode(value)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="measurement detached signature"):
        _verify(raw=raw, signature=ACQUISITION_KEY.sign(raw))


def test_invalid_outer_signature_and_wrong_outer_key_fail() -> None:
    raw = _raw()
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="acquisition detached signature"):
        _verify(raw=raw, signature=b"\0" * 64)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="acquisition key ID"):
        _verify(raw=raw, public_key=_public(MEASUREMENT_KEY))


def test_independent_expected_binding_mismatch_fails() -> None:
    expected = _expected()
    changed = replace(
        expected,
        bindings=replace(expected.bindings, topology_binding_sha256=_sha("other-topology")),
    )
    raw = _raw(expected)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="independent expected"):
        _verify(changed, raw=raw, signature=ACQUISITION_KEY.sign(raw))


def test_strict_two_second_age_and_expiry_boundaries() -> None:
    _verify(now=NOW + 1)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="strict two-second"):
        _verify(now=NOW + 2)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="strict two-second"):
        _verify(now=NOW + 3)


@pytest.mark.parametrize(
    "timing",
    [
        fs.Nano3FreshSafetyTiming(NOW - 1, NOW, NOW + 3),
        fs.Nano3FreshSafetyTiming(NOW, NOW + 2, NOW + 3),
        fs.Nano3FreshSafetyTiming(NOW, NOW, NOW + 4),
    ],
)
def test_sampling_and_ttl_chronology_is_bounded(timing: fs.Nano3FreshSafetyTiming) -> None:
    expected = replace(_expected(), timing=timing)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError):
        _raw(expected)


def test_parser_rejects_noncanonical_duplicate_float_unicode_and_depth() -> None:
    raw = _raw()
    duplicate = raw.replace(b'{"acquisition_id":', b'{"schema":"x","acquisition_id":', 1)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError):
        fs.parse_nano3_fixture_fresh_safety_acquisition(duplicate)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError):
        fs.parse_nano3_fixture_fresh_safety_acquisition(raw.replace(b'"rail_mv":20', b'"rail_mv":2.0'))
    with pytest.raises(fs.Nano3FixtureFreshSafetyError):
        fs.parse_nano3_fixture_fresh_safety_acquisition(raw.replace(b"station-r3", "státion-r3".encode()))
    deep = b'{"a":' * 13 + b"0" + b"}" * 13
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="nesting"):
        fs.parse_nano3_fixture_fresh_safety_acquisition(deep)


def test_parser_rejects_mutable_or_oversized_bytes_and_unknown_keys() -> None:
    with pytest.raises(fs.Nano3FixtureFreshSafetyError):
        fs.parse_nano3_fixture_fresh_safety_acquisition(bytearray(_raw()))  # type: ignore[arg-type]
    with pytest.raises(fs.Nano3FixtureFreshSafetyError):
        fs.parse_nano3_fixture_fresh_safety_acquisition(
            b"x" * (fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_RECORD_BYTES + 1)
        )
    value = _object(_raw())
    value["extra"] = True
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="keys differ"):
        fs.parse_nano3_fixture_fresh_safety_acquisition(_encode(value))


@pytest.mark.parametrize("public_key", [b"\x01" + b"\0" * 31, b"\0" * 32])
def test_small_order_public_keys_are_rejected(public_key: bytes) -> None:
    expected = _expected()
    key_id = "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()
    fixture = replace(expected.fixture, acquisition_key_id=key_id)
    changed = replace(expected, fixture=fixture)
    raw = _raw(changed)
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="small-order"):
        _verify(changed, raw=raw, signature=b"\0" * 64, public_key=public_key)


def test_noncanonical_signature_scalar_is_rejected() -> None:
    raw = _raw()
    signature = b"\0" * 32 + fs._ED25519_SUBGROUP_ORDER.to_bytes(32, "little")
    with pytest.raises(fs.Nano3FixtureFreshSafetyError, match="non-canonical"):
        _verify(raw=raw, signature=signature)
