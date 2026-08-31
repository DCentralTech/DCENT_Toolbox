# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from dataclasses import fields, replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_deployment_permit_v3 as p3


NOW = 2_000_000_000
KEY = Ed25519PrivateKey.from_private_bytes(bytes([81]) * 32)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _public(key: Ed25519PrivateKey = KEY) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _key_id(key: Ed25519PrivateKey = KEY) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _expected() -> p3.Nano3DeploymentPermitV3ExpectedBindings:
    return p3.Nano3DeploymentPermitV3ExpectedBindings(
        "00000000-0000-4000-8000-000000000501",
        p3.Nano3PermitV3Trust(_sha("trust-profile"), _key_id()),
        p3.Nano3PermitV3Release(
            _sha("release"),
            _sha("candidate"),
            _sha("rollback"),
            _sha("loader"),
            _sha("qualification"),
            _sha("protected-proof"),
        ),
        p3.Nano3PermitV3Target(
            "canaan",
            "nano3",
            "nano3-profile-r1",
            "nano3-rev-a",
            "nano3-unit-a",
            _sha("manufacturer-evidence"),
            _sha("fingerprint"),
        ),
        p3.Nano3PermitV3Fixture(
            "fixture-r3",
            "station-r3",
            "controller-r3",
            _sha("controller-firmware"),
            "charger-r3",
            _sha("charger-identity"),
            "cable-r3",
            _sha("cable-identity"),
        ),
        p3.Nano3PermitV3Session(
            "00000000-0000-4000-8000-000000000502",
            "00000000-0000-4000-8000-000000000503",
            _sha("challenge"),
            _sha("operation-nonce"),
        ),
        p3.Nano3PermitV3RecoveryCounter(
            _sha("recovery-set"), "nano3-counter-r3", 100, 101
        ),
        p3.Nano3PermitV3Preflight(True, True, True, True, True, True, True, True, True),
        p3.Nano3PermitV3Validity(NOW - 10, NOW + 300),
        p3.Nano3PermitV3Approval(
            p3.NANO3_DEPLOYMENT_PERMIT_V3_AUTHORIZATION_CLASS, True
        ),
    )


def _raw(expected: p3.Nano3DeploymentPermitV3ExpectedBindings | None = None) -> bytes:
    return p3.build_nano3_deployment_permit_v3(
        expected_bindings=expected or _expected()
    )


def _verify(
    expected: p3.Nano3DeploymentPermitV3ExpectedBindings | None = None,
    *,
    raw: bytes | None = None,
    signature: bytes | None = None,
    public_key: bytes | None = None,
    now: int = NOW,
) -> p3.Nano3DeploymentPermitV3Verification:
    expected = expected or _expected()
    raw = raw or _raw(expected)
    return p3.verify_nano3_deployment_permit_v3(
        record_bytes=raw,
        signature=signature or KEY.sign(raw),
        safety_public_key=public_key or _public(),
        expected_bindings=expected,
        verification_time_utc=now,
    )


def test_valid_permit_verifies_claims_but_grants_no_runtime_authority() -> None:
    result = _verify()
    assert result.signature_verified is True
    assert result.exact_expected_bindings_verified is True
    assert result.attended_preflight_claim_verified is True
    for item in fields(result):
        if item.name.endswith("_proven") or item.name.startswith("authorizes_"):
            assert getattr(result, item.name) is False
    assert result.device_contact == "none"


def test_builder_is_deterministic_and_round_trips() -> None:
    assert _raw() == _raw()
    assert p3.parse_nano3_deployment_permit_v3(_raw()).permit_id == _expected().permit_id


def test_independent_expected_binding_mismatch_fails() -> None:
    expected = _expected()
    raw = _raw(expected)
    changed = replace(
        expected,
        target=replace(expected.target, unit_asset_id="nano3-unit-b"),
    )
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="independent expected"):
        _verify(changed, raw=raw, signature=KEY.sign(raw))


def test_wrong_signature_and_key_fail() -> None:
    wrong = Ed25519PrivateKey.from_private_bytes(bytes([82]) * 32)
    raw = _raw()
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="detached signature"):
        _verify(raw=raw, signature=wrong.sign(raw))
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="key ID"):
        _verify(raw=raw, public_key=_public(wrong))


def test_validity_is_half_open_and_ttl_is_bounded() -> None:
    expected = _expected()
    _verify(expected, now=expected.validity.issued_at_utc)
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="not valid"):
        _verify(expected, now=expected.validity.expires_at_utc)
    validity = replace(
        expected.validity,
        expires_at_utc=expected.validity.issued_at_utc
        + p3.NANO3_DEPLOYMENT_PERMIT_V3_MAX_TTL_SECONDS
        + 1,
    )
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="TTL"):
        _raw(replace(expected, validity=validity))


def test_every_preflight_claim_must_be_true() -> None:
    expected = _expected()
    for name in p3.Nano3PermitV3Preflight.__dataclass_fields__:
        preflight = replace(expected.preflight, **{name: False})
        with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="must be true"):
            _raw(replace(expected, preflight=preflight))


def test_counter_must_be_exactly_adjacent() -> None:
    expected = _expected()
    changed = replace(expected.recovery_counter, required_current_counter=102)
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="plus one"):
        _raw(replace(expected, recovery_counter=changed))


def test_release_digest_alias_and_approval_downgrade_fail() -> None:
    expected = _expected()
    release = replace(
        expected.release,
        rollback_image_sha256=expected.release.candidate_image_sha256,
    )
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="distinct"):
        _raw(replace(expected, release=release))
    approval = replace(expected.approval, destructive_flash_under_interlock_authorized=False)
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="approval"):
        _raw(replace(expected, approval=approval))


@pytest.mark.parametrize(
    "raw",
    (
        b'{"schema":"dcent.nano3.deployment-permit.v3","schema":"x"}\n',
        b"{}",
        b'{"n":1.0}\n',
        b' {"n":1}\n',
        b"[[]]\n",
    ),
)
def test_parser_rejects_duplicate_float_noncanonical_and_nonobject(raw: bytes) -> None:
    with pytest.raises(p3.Nano3DeploymentPermitV3Error):
        p3.parse_nano3_deployment_permit_v3(raw)


def test_unknown_fields_and_schema_downgrade_fail() -> None:
    root = json.loads(_raw())
    root["unknown"] = True
    raw = p3.canonical_nano3_deployment_permit_v3_bytes(root)
    with pytest.raises(p3.Nano3DeploymentPermitV3Error):
        p3.parse_nano3_deployment_permit_v3(raw)
    root = json.loads(_raw())
    root["schema"] = "dcent.nano3.deployment-permit.v2"
    raw = p3.canonical_nano3_deployment_permit_v3_bytes(root)
    with pytest.raises(p3.Nano3DeploymentPermitV3Error):
        p3.parse_nano3_deployment_permit_v3(raw)


def test_small_order_key_and_noncanonical_signature_scalar_fail() -> None:
    identity = b"\x01" + b"\x00" * 31
    expected = _expected()
    forged = replace(
        expected,
        trust=replace(
            expected.trust,
            safety_authority_key_id="ed25519-sha256:"
            + hashlib.sha256(identity).hexdigest(),
        ),
    )
    raw = _raw(forged)
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="small-order"):
        _verify(
            forged,
            raw=raw,
            signature=identity + b"\x00" * 32,
            public_key=identity,
        )
    bad = KEY.sign(_raw())[:32] + p3.release_v6._ED25519_SUBGROUP_ORDER.to_bytes(
        32, "little"
    )
    with pytest.raises(p3.Nano3DeploymentPermitV3Error, match="scalar"):
        _verify(signature=bad)
