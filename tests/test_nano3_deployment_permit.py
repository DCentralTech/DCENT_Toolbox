# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for exact, short-lived Nano 3 deployment permits."""

from __future__ import annotations

import hashlib
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_deployment_permit as permit_module
from dcent_toolbox.core.nano3_deployment_permit import (
    NANO3_DEPLOYMENT_PERMIT_MAX_TTL_SECONDS,
    NANO3_DEPLOYMENT_PERMIT_SCHEMA,
    Nano3DeploymentPermitError,
    canonical_nano3_deployment_permit_bytes,
    parse_nano3_deployment_permit,
    verify_nano3_deployment_permit,
    verify_nano3_deployment_permit_signature,
)


NOW = 2_000_000_000


def _public_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _key_id(public_key: bytes) -> str:
    return "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()


def _permit(public_key: bytes) -> dict:
    return {
        "schema": NANO3_DEPLOYMENT_PERMIT_SCHEMA,
        "permit_id": "nano3-deploy-20260822-0001",
        "operation_nonce": "1" * 64,
        "authorization_class": "nano3-protected-coexistence",
        "release": {
            "manifest_sha256": "a" * 64,
            "image_sha256": "b" * 64,
            "qualification_record_sha256": "c" * 64,
        },
        "target": {
            "model": "nano3",
            "model_profile_revision": "nano3-kdimg-release-r1-recovery-master",
            "hardware_revision": "nano3-hw-rev-a",
            "unit_asset_id": "dcentral-nano3-unit-0001",
        },
        "assets": {
            "fixture_asset_id": "dcentral-nano3-interlock-0001",
            "charger_asset_id": "dcentral-28v-charger-0001",
            "cable_asset_id": "dcentral-5a-cable-0001",
        },
        "validity": {
            "issued_at_utc": NOW - 30,
            "expires_at_utc": NOW + 300,
        },
        "preflight": {
            "attended": True,
            "exact_assets_confirmed": True,
            "independent_interlock_armed": True,
            "normally_open_deenergized_test_passed": True,
            "edm_healthy": True,
            "e_stop_tested": True,
            "hashing_disabled_at_issue": True,
        },
        "safety_approval": {
            "algorithm": "ed25519",
            "safety_key_id": _key_id(public_key),
            "detached": True,
        },
    }


def _expected(public_key: bytes) -> dict:
    return {
        "expected_safety_key_id": _key_id(public_key),
        "expected_manifest_sha256": "a" * 64,
        "expected_image_sha256": "b" * 64,
        "expected_qualification_record_sha256": "c" * 64,
        "expected_model": "nano3",
        "expected_model_profile_revision": (
            "nano3-kdimg-release-r1-recovery-master"
        ),
        "expected_hardware_revision": "nano3-hw-rev-a",
        "expected_unit_asset_id": "dcentral-nano3-unit-0001",
        "expected_fixture_asset_id": "dcentral-nano3-interlock-0001",
        "expected_charger_asset_id": "dcentral-28v-charger-0001",
        "expected_cable_asset_id": "dcentral-5a-cable-0001",
    }


@pytest.fixture
def signed_permit(monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    public_key = _public_key(private_key)
    permit = _permit(public_key)
    record = canonical_nano3_deployment_permit_bytes(permit)
    monkeypatch.setattr(permit_module.time, "time", lambda: NOW)
    return {
        "private_key": private_key,
        "public_key": public_key,
        "permit": permit,
        "record": record,
        "signature": private_key.sign(record),
    }


def _verify(bundle: dict, **overrides):
    inputs = _expected(bundle["public_key"])
    inputs.update(overrides)
    return verify_nano3_deployment_permit(
        record_bytes=bundle["record"],
        signature=bundle["signature"],
        safety_public_key=bundle["public_key"],
        **inputs,
    )


def _resign(bundle: dict) -> None:
    bundle["record"] = canonical_nano3_deployment_permit_bytes(bundle["permit"])
    bundle["signature"] = bundle["private_key"].sign(bundle["record"])


def test_valid_permit_binds_every_identity_without_device_contact(signed_permit):
    result = _verify(signed_permit)

    assert result.signature_verified is True
    assert result.device_contact == "none"
    assert result.verification_time_utc == NOW
    assert result.permit.permit_id == "nano3-deploy-20260822-0001"
    assert result.permit.operation_nonce == "1" * 64
    assert result.permit.authorization_class == "nano3-protected-coexistence"
    assert result.permit.target.unit_asset_id == "dcentral-nano3-unit-0001"
    assert result.permit.assets.fixture_asset_id == "dcentral-nano3-interlock-0001"
    assert result.permit_sha256 == hashlib.sha256(signed_permit["record"]).hexdigest()
    assert result.safety_key_id == _key_id(signed_permit["public_key"])


def test_parser_returns_typed_non_authorizing_facts(signed_permit):
    parsed = parse_nano3_deployment_permit(signed_permit["record"])

    assert parsed.release.image_sha256 == "b" * 64
    assert parsed.target.hardware_revision == "nano3-hw-rev-a"
    assert parsed.preflight.independent_interlock_armed is True


def test_historical_signature_verifier_never_authorizes_contact(signed_permit):
    signed_permit["permit"]["validity"] = {
        "issued_at_utc": NOW - 900,
        "expires_at_utc": NOW - 1,
    }
    _resign(signed_permit)

    result = verify_nano3_deployment_permit_signature(
        record_bytes=signed_permit["record"],
        signature=signed_permit["signature"],
        safety_public_key=signed_permit["public_key"],
        **_expected(signed_permit["public_key"]),
    )

    assert result.signature_verified is True
    assert result.authorizes_device_contact is False
    assert result.device_contact == "none"


def test_bad_signature_is_rejected(signed_permit):
    signature = bytearray(signed_permit["signature"])
    signature[0] ^= 1

    with pytest.raises(Nano3DeploymentPermitError, match="signature is invalid"):
        verify_nano3_deployment_permit(
            record_bytes=signed_permit["record"],
            signature=bytes(signature),
            safety_public_key=signed_permit["public_key"],
            **_expected(signed_permit["public_key"]),
        )


def test_expected_safety_key_id_must_match_supplied_raw_key(signed_permit):
    with pytest.raises(Nano3DeploymentPermitError, match="does not match the expected key ID"):
        _verify(signed_permit, expected_safety_key_id="ed25519-sha256:" + "0" * 64)


def test_signed_safety_key_id_must_match_caller_expectation(signed_permit):
    signed_permit["permit"]["safety_approval"]["safety_key_id"] = (
        "ed25519-sha256:" + "0" * 64
    )
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="signed safety key ID"):
        _verify(signed_permit)


@pytest.mark.parametrize("bad_length", [31, 33])
def test_public_key_must_be_exactly_32_raw_bytes(signed_permit, bad_length):
    with pytest.raises(Nano3DeploymentPermitError, match="exactly 32 raw bytes"):
        verify_nano3_deployment_permit(
            record_bytes=signed_permit["record"],
            signature=signed_permit["signature"],
            safety_public_key=b"K" * bad_length,
            **_expected(signed_permit["public_key"]),
        )


@pytest.mark.parametrize("bad_length", [0, 63, 65])
def test_signature_must_be_exactly_64_raw_bytes(signed_permit, bad_length):
    with pytest.raises(Nano3DeploymentPermitError, match="exactly 64 raw bytes"):
        verify_nano3_deployment_permit(
            record_bytes=signed_permit["record"],
            signature=b"S" * bad_length,
            safety_public_key=signed_permit["public_key"],
            **_expected(signed_permit["public_key"]),
        )


def test_noncanonical_json_is_rejected_even_when_signed(signed_permit):
    signed_permit["record"] = json.dumps(
        signed_permit["permit"], indent=2, sort_keys=True
    ).encode("ascii")
    signed_permit["signature"] = signed_permit["private_key"].sign(
        signed_permit["record"]
    )

    with pytest.raises(Nano3DeploymentPermitError, match="not canonical"):
        _verify(signed_permit)


def test_duplicate_json_key_is_rejected_even_when_signed(signed_permit):
    original = signed_permit["record"].decode("ascii")
    duplicate = original.replace(
        f'"schema":"{NANO3_DEPLOYMENT_PERMIT_SCHEMA}"',
        f'"schema":"{NANO3_DEPLOYMENT_PERMIT_SCHEMA}",'
        f'"schema":"{NANO3_DEPLOYMENT_PERMIT_SCHEMA}"',
        1,
    ).encode("ascii")
    signed_permit["record"] = duplicate
    signed_permit["signature"] = signed_permit["private_key"].sign(duplicate)

    with pytest.raises(Nano3DeploymentPermitError, match="repeats JSON key 'schema'"):
        _verify(signed_permit)


@pytest.mark.parametrize(
    ("section", "key"),
    [
        (None, "unexpected"),
        ("release", "unexpected"),
        ("target", "unexpected"),
        ("assets", "unexpected"),
        ("validity", "unexpected"),
        ("preflight", "unexpected"),
        ("safety_approval", "unexpected"),
    ],
)
def test_unknown_keys_are_rejected_at_every_level(signed_permit, section, key):
    target = signed_permit["permit"] if section is None else signed_permit["permit"][section]
    target[key] = "extra"
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match=r"unknown=\['unexpected'\]"):
        _verify(signed_permit)


def test_native_authorization_class_is_never_admitted(signed_permit):
    signed_permit["permit"]["authorization_class"] = "nano3-native-production"
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="protected coexistence only"):
        _verify(signed_permit)


@pytest.mark.parametrize(
    "field",
    [
        "attended",
        "exact_assets_confirmed",
        "independent_interlock_armed",
        "normally_open_deenergized_test_passed",
        "edm_healthy",
        "e_stop_tested",
        "hashing_disabled_at_issue",
    ],
)
@pytest.mark.parametrize("bad_value", [False, 0, 1, "true"])
def test_every_preflight_fact_must_be_boolean_true(
    signed_permit, field, bad_value
):
    signed_permit["permit"]["preflight"][field] = bad_value
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match=field):
        _verify(signed_permit)


@pytest.mark.parametrize("field", ["issued_at_utc", "expires_at_utc"])
def test_bool_as_timestamp_is_rejected(signed_permit, field):
    signed_permit["permit"]["validity"][field] = True
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="must be an integer"):
        _verify(signed_permit)


def test_floating_point_numbers_are_rejected(signed_permit):
    record = signed_permit["record"].replace(
        str(NOW - 30).encode("ascii"), b"1999999970.0", 1
    )
    signed_permit["record"] = record
    signed_permit["signature"] = signed_permit["private_key"].sign(record)

    with pytest.raises(Nano3DeploymentPermitError, match="non-integer number"):
        _verify(signed_permit)


@pytest.mark.parametrize("ttl", [0, -1, NANO3_DEPLOYMENT_PERMIT_MAX_TTL_SECONDS + 1])
def test_ttl_must_be_positive_and_at_most_900_seconds(signed_permit, ttl):
    issued = signed_permit["permit"]["validity"]["issued_at_utc"]
    signed_permit["permit"]["validity"]["expires_at_utc"] = issued + ttl
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="TTL must be in 1..900"):
        _verify(signed_permit)


def test_exactly_900_second_ttl_is_admitted(signed_permit):
    signed_permit["permit"]["validity"] = {
        "issued_at_utc": NOW - 1,
        "expires_at_utc": NOW - 1 + NANO3_DEPLOYMENT_PERMIT_MAX_TTL_SECONDS,
    }
    _resign(signed_permit)

    assert _verify(signed_permit).signature_verified is True


def test_not_yet_issued_permit_is_rejected_using_internal_clock(signed_permit):
    signed_permit["permit"]["validity"] = {
        "issued_at_utc": NOW + 1,
        "expires_at_utc": NOW + 100,
    }
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="current system time"):
        _verify(signed_permit)


def test_expiry_is_exclusive_at_current_system_time(signed_permit):
    signed_permit["permit"]["validity"] = {
        "issued_at_utc": NOW - 10,
        "expires_at_utc": NOW,
    }
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="current system time"):
        _verify(signed_permit)


@pytest.mark.parametrize(
    ("argument", "value", "message"),
    [
        ("expected_manifest_sha256", "d" * 64, "release/qualification"),
        ("expected_image_sha256", "d" * 64, "release/qualification"),
        (
            "expected_qualification_record_sha256",
            "d" * 64,
            "release/qualification",
        ),
        ("expected_model_profile_revision", "nano3-profile-r2", "target identity"),
        ("expected_hardware_revision", "nano3-hw-rev-b", "target identity"),
        ("expected_unit_asset_id", "dcentral-nano3-unit-0002", "target identity"),
        (
            "expected_fixture_asset_id",
            "dcentral-nano3-interlock-0002",
            "fixture/charger/cable",
        ),
        (
            "expected_charger_asset_id",
            "dcentral-28v-charger-0002",
            "fixture/charger/cable",
        ),
        (
            "expected_cable_asset_id",
            "dcentral-5a-cable-0002",
            "fixture/charger/cable",
        ),
    ],
)
def test_caller_expected_identity_must_match_signed_permit(
    signed_permit, argument, value, message
):
    with pytest.raises(Nano3DeploymentPermitError, match=message):
        _verify(signed_permit, **{argument: value})


@pytest.mark.parametrize(
    ("section", "field"),
    [
        (None, "permit_id"),
        ("target", "model_profile_revision"),
        ("target", "hardware_revision"),
        ("target", "unit_asset_id"),
        ("assets", "fixture_asset_id"),
        ("assets", "charger_asset_id"),
        ("assets", "cable_asset_id"),
    ],
)
def test_placeholder_identities_are_rejected(signed_permit, section, field):
    target = signed_permit["permit"] if section is None else signed_permit["permit"][section]
    target[field] = "TBD_PENDING"
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="non-placeholder ASCII"):
        _verify(signed_permit)


def test_non_ascii_identity_is_rejected(signed_permit):
    signed_permit["permit"]["assets"]["cable_asset_id"] = "câble-0001"
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="printable"):
        _verify(signed_permit)


def test_uppercase_hash_is_rejected(signed_permit):
    signed_permit["permit"]["release"]["image_sha256"] = "B" * 64
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="lowercase SHA-256"):
        _verify(signed_permit)


@pytest.mark.parametrize("nonce", ["0" * 63, "0" * 65, "G" * 64])
def test_operation_nonce_must_be_exact_32_byte_lowercase_hex(
    signed_permit, nonce
):
    signed_permit["permit"]["operation_nonce"] = nonce
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="lowercase SHA-256"):
        _verify(signed_permit)


def test_operation_nonce_must_be_nonzero(signed_permit):
    signed_permit["permit"]["operation_nonce"] = "0" * 64
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="must be nonzero"):
        _verify(signed_permit)


def test_wrong_model_is_rejected(signed_permit):
    signed_permit["permit"]["target"]["model"] = "nano3s"
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="exactly 'nano3'"):
        _verify(signed_permit)


def test_safety_approval_is_closed_and_detached(signed_permit):
    signed_permit["permit"]["safety_approval"]["detached"] = False
    _resign(signed_permit)

    with pytest.raises(Nano3DeploymentPermitError, match="must be detached"):
        _verify(signed_permit)


def test_record_type_and_size_are_bounded(signed_permit):
    with pytest.raises(Nano3DeploymentPermitError, match="supplied as bytes"):
        parse_nano3_deployment_permit("not bytes")
    with pytest.raises(Nano3DeploymentPermitError, match="size"):
        parse_nano3_deployment_permit(b"")
