# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for Nano 3 global-consumption request v2."""

from __future__ import annotations

import hashlib
import json
from dataclasses import fields, replace
from typing import Dict

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_global_consumption_request_v2 as gr
from dcent_toolbox.core import nano3_global_consumption_v2 as gc


NOW = 2_000_000_000
REQUESTER_KEY = Ed25519PrivateKey.from_private_bytes(bytes([50]) * 32)
AUTHORITY_KEY = Ed25519PrivateKey.from_private_bytes(bytes([51]) * 32)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _public(key: Ed25519PrivateKey = REQUESTER_KEY) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _key_id(key: Ed25519PrivateKey = REQUESTER_KEY) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _expected() -> gr.Nano3GlobalConsumptionRequestV2ExpectedBindings:
    return gr.Nano3GlobalConsumptionRequestV2ExpectedBindings(
        request_id="00000000-0000-4000-8000-000000000202",
        requester_key_id=_key_id(),
        trust=gc.Nano3GlobalConsumptionV2Trust(
            "nano3-fixture-erase-trust-v2", "r1", _sha("trust")
        ),
        authority=gr.Nano3GlobalConsumptionRequestV2Authority(
            "dcent.nano3.production-consumption",
            "authority-primary-ca",
            _key_id(AUTHORITY_KEY),
            "00000000-0000-4000-8000-000000000203",
            100,
            101,
            _sha("predecessor-receipt"),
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
        intent=gr.Nano3GlobalConsumptionRequestV2Intent(
            gr.NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_OPERATION,
            True,
            True,
            True,
            True,
            True,
        ),
        timing=gr.Nano3GlobalConsumptionRequestV2Timing(NOW, NOW + 5),
    )


def _raw(
    expected: gr.Nano3GlobalConsumptionRequestV2ExpectedBindings | None = None,
) -> bytes:
    return gr.build_nano3_global_consumption_request_v2(
        expected_bindings=expected or _expected()
    )


def _verify(
    expected: gr.Nano3GlobalConsumptionRequestV2ExpectedBindings | None = None,
    *,
    raw: bytes | None = None,
    signature: bytes | None = None,
    public_key: bytes | None = None,
    now: int = NOW + 1,
) -> gr.Nano3GlobalConsumptionRequestV2Verification:
    expected = expected or _expected()
    raw = raw or _raw(expected)
    return gr.verify_nano3_global_consumption_request_v2(
        record_bytes=raw,
        signature=signature or REQUESTER_KEY.sign(raw),
        requester_public_key=public_key or _public(),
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


def test_valid_signature_verifies_only_signed_request_claims() -> None:
    result = _verify()
    assert result.signature_verified is True
    assert result.exact_expected_bindings_verified is True
    assert result.adjacent_sequence_requested is True
    assert result.no_refund_intent_verified is True
    assert result.verification_scope == "signed-request-claims-only"
    for item in fields(result):
        if item.name in {
            "signature_verified",
            "exact_expected_bindings_verified",
            "adjacent_sequence_requested",
            "no_refund_intent_verified",
        }:
            continue
        if item.type is bool or item.name.startswith("authorizes_"):
            assert getattr(result, item.name) is False
    assert result.device_contact == "none"


def test_builder_and_parser_are_deterministic() -> None:
    raw = _raw()
    assert raw == _raw()
    assert gr.parse_nano3_global_consumption_request_v2(raw).request_id == (
        _expected().request_id
    )


@pytest.mark.parametrize(
    "field",
    (
        "no_refund_acknowledged",
        "online_authority_required",
        "reject_replay_required",
        "durable_receipt_required",
        "rollback_protection_required",
    ),
)
def test_every_consumption_intent_is_mandatory(field: str) -> None:
    expected = _expected()
    changed = replace(expected.intent, **{field: False})
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="exactly true"):
        _raw(replace(expected, intent=changed))


@pytest.mark.parametrize("current", (100, 102))
def test_requested_sequence_must_be_exactly_adjacent(current: int) -> None:
    expected = _expected()
    authority = replace(expected.authority, requested_consumption_sequence=current)
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="plus one"):
        _raw(replace(expected, authority=authority))


def test_complete_independent_expected_binding_mismatch_fails() -> None:
    expected = _expected()
    changed = replace(
        expected,
        bindings=replace(expected.bindings, candidate_image_sha256=_sha("other")),
    )
    raw = _raw(expected)
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="independent expected"):
        _verify(changed, raw=raw, signature=REQUESTER_KEY.sign(raw))


def test_wrong_signature_and_wrong_requester_key_fail() -> None:
    raw = _raw()
    other = Ed25519PrivateKey.from_private_bytes(bytes([52]) * 32)
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="signature"):
        _verify(raw=raw, signature=other.sign(raw))
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="key ID"):
        _verify(raw=raw, public_key=_public(other), signature=other.sign(raw))


def test_request_liveness_is_half_open() -> None:
    _verify(now=NOW)
    _verify(now=NOW + 4)
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="not live"):
        _verify(now=NOW + 5)
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="not live"):
        _verify(now=NOW - 1)


@pytest.mark.parametrize(
    "timing",
    (
        gr.Nano3GlobalConsumptionRequestV2Timing(NOW, NOW),
        gr.Nano3GlobalConsumptionRequestV2Timing(NOW + 1, NOW),
        gr.Nano3GlobalConsumptionRequestV2Timing(NOW, NOW + 6),
    ),
)
def test_request_chronology_and_ttl_fail_closed(
    timing: gr.Nano3GlobalConsumptionRequestV2Timing,
) -> None:
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error):
        _raw(replace(_expected(), timing=timing))


def test_parser_rejects_wrong_schema_operation_role_and_detached_policy() -> None:
    for path, value in (
        (("schema",), "dcent.nano3.global-consumption-request.v1"),
        (("intent", "operation"), "consume"),
        (("signer", "role"), "fixture"),
        (("signer", "detached"), False),
    ):
        record = _object(_raw())
        if len(path) == 1:
            record[path[0]] = value
        else:
            nested = record[path[0]]
            assert isinstance(nested, dict)
            nested[path[1]] = value
        with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error):
            gr.parse_nano3_global_consumption_request_v2(_encode(record))


def test_parser_rejects_duplicate_float_unicode_depth_unknown_and_zero_digest() -> None:
    raw = _raw()
    duplicate = raw.replace(b'{"authority":', b'{"schema":"x","authority":', 1)
    malformed = (
        duplicate,
        raw.replace(b'"requested_consumption_sequence":101', b'"requested_consumption_sequence":10.1'),
        raw.replace(b"authority-primary-ca", "authórity-primary-ca".encode()),
        b'{"a":' * 13 + b"0" + b"}" * 13,
        raw.replace(_sha("release").encode(), b"0" * 64),
    )
    for value in malformed:
        with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error):
            gr.parse_nano3_global_consumption_request_v2(value)
    record = _object(raw)
    record["extra"] = True
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="fields differ"):
        gr.parse_nano3_global_consumption_request_v2(_encode(record))


def test_parser_rejects_mutable_oversized_and_noncanonical_input() -> None:
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error):
        gr.parse_nano3_global_consumption_request_v2(bytearray(_raw()))  # type: ignore[arg-type]
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error):
        gr.parse_nano3_global_consumption_request_v2(
            b"x" * (gr.NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_MAX_BYTES + 1)
        )
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="canonical"):
        gr.parse_nano3_global_consumption_request_v2(_raw().replace(b":", b": ", 1))


@pytest.mark.parametrize("public_key", (b"\x01" + b"\0" * 31, b"\0" * 32))
def test_small_order_requester_public_keys_are_rejected(public_key: bytes) -> None:
    expected = _expected()
    changed = replace(
        expected,
        requester_key_id="ed25519-sha256:" + hashlib.sha256(public_key).hexdigest(),
    )
    raw = _raw(changed)
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="small-order"):
        _verify(changed, raw=raw, signature=b"\0" * 64, public_key=public_key)


def test_noncanonical_signature_scalar_is_rejected() -> None:
    raw = _raw()
    signature = b"\0" * 32 + gc._ED25519_SUBGROUP_ORDER.to_bytes(32, "little")
    with pytest.raises(gr.Nano3GlobalConsumptionRequestV2Error, match="non-canonical"):
        _verify(raw=raw, signature=signature)
