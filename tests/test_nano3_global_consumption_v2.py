# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for Nano 3 global-consumption receipt v2."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from typing import Dict

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_global_consumption_v2 as gc


NOW = 2_000_000_000
KEY = Ed25519PrivateKey.from_private_bytes(bytes([51]) * 32)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _public(key: Ed25519PrivateKey = KEY) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _key_id(key: Ed25519PrivateKey = KEY) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _expected() -> gc.Nano3GlobalConsumptionV2ExpectedBindings:
    return gc.Nano3GlobalConsumptionV2ExpectedBindings(
        receipt_id="00000000-0000-4000-8000-000000000201",
        request_id="00000000-0000-4000-8000-000000000202",
        request_sha256=_sha("request"),
        trust=gc.Nano3GlobalConsumptionV2Trust(
            "nano3-fixture-erase-trust-v2", "r1", _sha("trust")
        ),
        authority=gc.Nano3GlobalConsumptionV2Authority(
            "dcent.nano3.production-consumption",
            "authority-primary-ca",
            _key_id(),
            "00000000-0000-4000-8000-000000000203",
            100,
            101,
            _sha("predecessor-receipt"),
            True,
            True,
            True,
            True,
        ),
        session=gc.Nano3GlobalConsumptionV2Session(
            "00000000-0000-4000-8000-000000000204",
            "00000000-0000-4000-8000-000000000205",
            _sha("host-challenge"),
            _sha("operation-nonce"),
        ),
        target=gc.Nano3GlobalConsumptionV2Target(
            "nano3-unit-r3",
            "canaan",
            "nano3",
            "nano3-rev-a",
            _sha("manufacturer-evidence"),
            _sha("nand-fingerprint"),
        ),
        bindings=gc.Nano3GlobalConsumptionV2Bindings(
            _sha("release"),
            _sha("permit"),
            _sha("qualification"),
            _sha("protected-proof"),
            _sha("candidate"),
            _sha("rollback"),
            _sha("recovery-set"),
            _sha("first-usb"),
            _sha("live-fingerprint"),
            _sha("fresh-safety"),
        ),
        outcome=gc.NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_OUTCOME,
        timing=gc.Nano3GlobalConsumptionV2Timing(NOW, NOW, NOW + 5),
    )


def _raw(expected: gc.Nano3GlobalConsumptionV2ExpectedBindings | None = None) -> bytes:
    return gc.build_nano3_global_consumption_receipt_v2(
        expected_bindings=expected or _expected()
    )


def _verify(
    expected: gc.Nano3GlobalConsumptionV2ExpectedBindings | None = None,
    *,
    raw: bytes | None = None,
    signature: bytes | None = None,
    public_key: bytes | None = None,
    now: int = NOW + 1,
) -> gc.Nano3GlobalConsumptionV2Verification:
    expected = expected or _expected()
    raw = raw or _raw(expected)
    return gc.verify_nano3_global_consumption_receipt_v2(
        record_bytes=raw,
        signature=signature or KEY.sign(raw),
        authority_public_key=public_key or _public(),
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


def test_valid_signature_verifies_claims_but_not_the_remote_ledger() -> None:
    result = _verify()
    assert result.signature_verified is True
    assert result.exact_expected_bindings_verified is True
    assert result.adjacent_sequence_attested is True
    assert result.online_authority_attested is True
    assert result.durable_append_attested is True
    assert result.nonce_uniqueness_attested is True
    assert result.global_uniqueness_proven is False
    assert result.ledger_durability_proven is False
    assert result.trusted_time_proven is False
    assert result.physical_target_identity_proven is False
    assert result.authorizes_device_contact is False
    assert result.authorizes_erase is False
    assert result.authorizes_mutation is False
    assert result.authorizes_native_tx is False
    assert result.authorizes_energization is False
    assert result.device_contact == "none"


def test_builder_is_deterministic() -> None:
    assert _raw() == _raw()


@pytest.mark.parametrize(
    "field",
    (
        "online_authority_reached",
        "nonce_index_unique_claimed",
        "durable_append_committed",
        "rollback_protected",
    ),
)
def test_every_global_ledger_claim_is_mandatory(field: str) -> None:
    expected = _expected()
    authority = replace(expected.authority, **{field: False})
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="exactly true"):
        _raw(replace(expected, authority=authority))


@pytest.mark.parametrize(
    ("predecessor", "current"),
    ((100, 100), (100, 102), (gc.NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_SEQUENCE, 1)),
)
def test_consumption_sequence_must_be_adjacent(predecessor: int, current: int) -> None:
    expected = _expected()
    authority = replace(
        expected.authority,
        predecessor_sequence=predecessor,
        consumption_sequence=current,
    )
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="sequence"):
        _raw(replace(expected, authority=authority))


def test_independent_expected_binding_mismatch_fails() -> None:
    expected = _expected()
    changed = replace(
        expected,
        bindings=replace(expected.bindings, candidate_image_sha256=_sha("other-candidate")),
    )
    raw = _raw(expected)
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="independent expected"):
        _verify(changed, raw=raw, signature=KEY.sign(raw))


def test_wrong_signature_and_wrong_key_fail() -> None:
    raw = _raw()
    other = Ed25519PrivateKey.from_private_bytes(bytes([52]) * 32)
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="detached signature"):
        _verify(raw=raw, signature=other.sign(raw))
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="key ID"):
        _verify(raw=raw, public_key=_public(other), signature=other.sign(raw))


def test_strict_two_second_age_and_expiry() -> None:
    _verify(now=NOW + 1)
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="strict two-second"):
        _verify(now=NOW + 2)
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="strict two-second"):
        _verify(now=NOW + 5)


@pytest.mark.parametrize(
    "timing",
    (
        gc.Nano3GlobalConsumptionV2Timing(NOW + 1, NOW, NOW + 5),
        gc.Nano3GlobalConsumptionV2Timing(NOW, NOW, NOW + 6),
        gc.Nano3GlobalConsumptionV2Timing(NOW, NOW, NOW),
    ),
)
def test_chronology_and_ttl_fail_closed(timing: gc.Nano3GlobalConsumptionV2Timing) -> None:
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error):
        _raw(replace(_expected(), timing=timing))


def test_parser_rejects_wrong_schema_outcome_and_signer_policy() -> None:
    for path, value in (
        (("schema",), "dcent.nano3.global-consumption-receipt.v1"),
        (("outcome",), "consumed"),
        (("signer", "role"), "fixture"),
    ):
        record = _object(_raw())
        if len(path) == 1:
            record[path[0]] = value
        else:
            nested = record[path[0]]
            assert isinstance(nested, dict)
            nested[path[1]] = value
        with pytest.raises(gc.Nano3GlobalConsumptionV2Error):
            gc.parse_nano3_global_consumption_receipt_v2(_encode(record))


def test_parser_rejects_duplicate_float_unicode_depth_and_unknown_key() -> None:
    raw = _raw()
    duplicate = raw.replace(b'{"authority":', b'{"schema":"x","authority":', 1)
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error):
        gc.parse_nano3_global_consumption_receipt_v2(duplicate)
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error):
        gc.parse_nano3_global_consumption_receipt_v2(
            raw.replace(b'"consumption_sequence":101', b'"consumption_sequence":10.1')
        )
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error):
        gc.parse_nano3_global_consumption_receipt_v2(
            raw.replace(b"authority-primary-ca", "authórity-primary-ca".encode())
        )
    deep = b'{"a":' * 13 + b"0" + b"}" * 13
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="nesting"):
        gc.parse_nano3_global_consumption_receipt_v2(deep)
    record = _object(raw)
    record["extra"] = True
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="keys differ"):
        gc.parse_nano3_global_consumption_receipt_v2(_encode(record))


def test_parser_rejects_mutable_and_oversized_input() -> None:
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error):
        gc.parse_nano3_global_consumption_receipt_v2(bytearray(_raw()))  # type: ignore[arg-type]
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error):
        gc.parse_nano3_global_consumption_receipt_v2(
            b"x" * (gc.NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_BYTES + 1)
        )


@pytest.mark.parametrize("public_key", (b"\x01" + b"\0" * 31, b"\0" * 32))
def test_small_order_public_keys_are_rejected(public_key: bytes) -> None:
    expected = _expected()
    key_id = "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()
    authority = replace(expected.authority, authority_key_id=key_id)
    changed = replace(expected, authority=authority)
    raw = _raw(changed)
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="small-order"):
        _verify(changed, raw=raw, signature=b"\0" * 64, public_key=public_key)


def test_noncanonical_signature_scalar_is_rejected() -> None:
    raw = _raw()
    signature = b"\0" * 32 + gc._ED25519_SUBGROUP_ORDER.to_bytes(32, "little")
    with pytest.raises(gc.Nano3GlobalConsumptionV2Error, match="non-canonical"):
        _verify(raw=raw, signature=signature)
