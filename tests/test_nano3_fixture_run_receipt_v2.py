# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for Nano 3 fixture-run receipt v2."""

from __future__ import annotations

import hashlib
import json
from dataclasses import fields, replace
from typing import Dict

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import k230_release_manifest_v6 as r6
from dcent_toolbox.core import nano3_fixture_run_receipt_v2 as rr
from dcent_toolbox.core import nano3_protected_coexistence_proof_v3 as pc3


NOW = 2_000_000_000
KEY = Ed25519PrivateKey.from_private_bytes(bytes([61]) * 32)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _public(key: Ed25519PrivateKey = KEY) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _key_id(key: Ed25519PrivateKey = KEY) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _run_summary() -> pc3.Nano3ProtectedV3RunSummary:
    return pc3.Nano3ProtectedV3RunSummary(
        pc3.NANO3_PROTECTED_COEXISTENCE_RUN_SUMMARY_V2_SCHEMA,
        "nano3-fixture-run-v2",
        40,
        41,
        "00000000-0000-4000-8000-000000000301",
        "5.10.4-k230-dcent",
        "rootfs_1",
        _sha("btcminer"),
        "root",
        True,
        True,
        NOW - 700,
        NOW - 100,
        3,
        0,
        0,
        4_000_000_000_000,
        True,
        2_200,
        70_000,
        85_000,
        _sha("evidence-manifest"),
        _sha("boot-identity"),
        _sha("mining-window"),
        _sha("payout-validation"),
        _sha("post-hash-ssh"),
        _sha("stock-runtime"),
        _sha("thermal-fan"),
        pc3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_OUTCOME,
        True,
    )


def _expected() -> rr.Nano3FixtureRunReceiptV2ExpectedBindings:
    run = _run_summary()
    return rr.Nano3FixtureRunReceiptV2ExpectedBindings(
        receipt_id="00000000-0000-4000-8000-000000000302",
        trust=rr.Nano3FixtureRunReceiptV2Trust(_sha("trust"), _key_id()),
        release=rr.Nano3FixtureRunReceiptV2Release(
            _sha("candidate-manifest"),
            _sha("deployment-permit"),
            _sha("qualification"),
            _sha("candidate-image"),
        ),
        target=pc3.Nano3ProtectedV3Target(
            "canaan",
            "nano3",
            "nano3-profile-r1",
            "nano3-rev-a",
            "nano3-unit-r3",
            _sha("manufacturer-evidence"),
            _sha("nand-fingerprint"),
        ),
        fixture=pc3.Nano3ProtectedV3Fixture(
            "fixture-r3",
            "station-r3",
            "controller-r3",
            _sha("controller-firmware"),
            "charger-r3",
            _sha("charger-identity"),
            "cable-r3",
            _sha("cable-identity"),
        ),
        session=rr.Nano3FixtureRunReceiptV2Session(
            "00000000-0000-4000-8000-000000000303",
            "00000000-0000-4000-8000-000000000304",
            _sha("host-challenge"),
            _sha("operation-nonce"),
        ),
        run_summary=run,
        commit=rr.Nano3FixtureRunReceiptV2Commit(
            run.counter_domain,
            run.predecessor_counter,
            run.receipt_counter,
            run.observation_ended_at_utc + 1,
            True,
            True,
            rr.NANO3_FIXTURE_RUN_RECEIPT_V2_OUTCOME,
        ),
    )


def _raw(expected: rr.Nano3FixtureRunReceiptV2ExpectedBindings | None = None) -> bytes:
    return rr.build_nano3_fixture_run_receipt_v2(
        expected_bindings=expected or _expected()
    )


def _verify(
    expected: rr.Nano3FixtureRunReceiptV2ExpectedBindings | None = None,
    *,
    raw: bytes | None = None,
    signature: bytes | None = None,
    public_key: bytes | None = None,
    now: int = NOW,
) -> rr.Nano3FixtureRunReceiptV2Verification:
    expected = expected or _expected()
    raw = raw or _raw(expected)
    return rr.verify_nano3_fixture_run_receipt_v2(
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


def test_valid_receipt_verifies_signed_claims_without_runtime_authority() -> None:
    result = _verify()
    assert result.signature_verified is True
    assert result.exact_expected_bindings_verified is True
    assert result.run_summary_semantics_verified is True
    assert result.adjacent_counter_attested is True
    assert result.durable_log_attested is True
    assert result.rollback_protection_attested is True
    assert result.verification_scope == "signed-run-receipt-claims-only"
    positive = {
        "signature_verified",
        "exact_expected_bindings_verified",
        "run_summary_semantics_verified",
        "adjacent_counter_attested",
        "durable_log_attested",
        "rollback_protection_attested",
    }
    for item in fields(result):
        if item.name not in positive and (
            item.type is bool or item.name.startswith("authorizes_")
        ):
            assert getattr(result, item.name) is False
    assert result.device_contact == "none"


def test_builder_and_summary_hash_are_deterministic() -> None:
    raw = _raw()
    result = _verify(raw=raw)
    assert raw == _raw()
    assert result.run_summary_sha256 == hashlib.sha256(
        pc3.canonical_nano3_protected_coexistence_run_summary_v2_bytes(
            _run_summary()
        )
    ).hexdigest()


@pytest.mark.parametrize("field", ("durable_log_committed", "rollback_protected"))
def test_commit_claims_are_mandatory(field: str) -> None:
    expected = _expected()
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="exactly true"):
        _raw(replace(expected, commit=replace(expected.commit, **{field: False})))


@pytest.mark.parametrize("receipt_counter", (40, 42))
def test_commit_counter_must_be_adjacent_and_match_summary(receipt_counter: int) -> None:
    expected = _expected()
    commit = replace(expected.commit, receipt_counter=receipt_counter)
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="counter"):
        _raw(replace(expected, commit=commit))


@pytest.mark.parametrize("offset", (-1, 6))
def test_commit_latency_is_bounded_after_run(offset: int) -> None:
    expected = _expected()
    commit = replace(
        expected.commit,
        committed_at_utc=expected.run_summary.observation_ended_at_utc + offset,
    )
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="latency"):
        _raw(replace(expected, commit=commit))


def test_independent_expected_binding_mismatch_fails() -> None:
    expected = _expected()
    changed = replace(
        expected,
        target=replace(expected.target, hardware_revision="nano3-rev-b"),
    )
    raw = _raw(expected)
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="independent expected"):
        _verify(changed, raw=raw, signature=KEY.sign(raw))


def test_wrong_signature_and_wrong_key_fail() -> None:
    raw = _raw()
    other = Ed25519PrivateKey.from_private_bytes(bytes([62]) * 32)
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="signature"):
        _verify(raw=raw, signature=other.sign(raw))
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="key ID"):
        _verify(raw=raw, public_key=_public(other), signature=other.sign(raw))


def test_receipt_must_not_be_future_dated_or_older_than_seven_days() -> None:
    committed = _expected().commit.committed_at_utc
    _verify(now=committed)
    _verify(now=committed + rr.NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_AGE_SECONDS)
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="future-dated"):
        _verify(now=committed - 1)
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="older"):
        _verify(now=committed + rr.NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_AGE_SECONDS + 1)


def test_parser_rejects_wrong_schema_outcome_role_and_detached_policy() -> None:
    for path, value in (
        (("schema",), "dcent.nano3.fixture-run-receipt.v1"),
        (("commit", "outcome"), "complete"),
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
        with pytest.raises(rr.Nano3FixtureRunReceiptV2Error):
            rr.parse_nano3_fixture_run_receipt_v2(_encode(record))


def test_parser_rejects_invalid_run_summary_semantics() -> None:
    record = _object(_raw())
    summary = record["run_summary"]
    assert isinstance(summary, dict)
    summary["accepted_share_delta"] = 1
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="content"):
        rr.parse_nano3_fixture_run_receipt_v2(_encode(record))


def test_parser_rejects_duplicate_float_unicode_depth_unknown_and_zero_digest() -> None:
    raw = _raw()
    malformed = (
        raw.replace(b'{"commit":', b'{"schema":"x","commit":', 1),
        raw.replace(b'"receipt_counter":41', b'"receipt_counter":4.1'),
        raw.replace(b"station-r3", "statión-r3".encode()),
        b'{"a":' * 19 + b"0" + b"}" * 19,
        raw.replace(_sha("candidate-manifest").encode(), b"0" * 64),
    )
    for value in malformed:
        with pytest.raises(rr.Nano3FixtureRunReceiptV2Error):
            rr.parse_nano3_fixture_run_receipt_v2(value)
    record = _object(raw)
    record["extra"] = True
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="fields differ"):
        rr.parse_nano3_fixture_run_receipt_v2(_encode(record))


def test_parser_rejects_mutable_oversized_and_noncanonical_input() -> None:
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error):
        rr.parse_nano3_fixture_run_receipt_v2(bytearray(_raw()))  # type: ignore[arg-type]
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error):
        rr.parse_nano3_fixture_run_receipt_v2(
            b"x" * (rr.NANO3_FIXTURE_RUN_RECEIPT_V2_MAX_BYTES + 1)
        )
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="canonical"):
        rr.parse_nano3_fixture_run_receipt_v2(_raw().replace(b":", b": ", 1))


@pytest.mark.parametrize("public_key", (b"\x01" + b"\0" * 31, b"\0" * 32))
def test_small_order_authority_keys_are_rejected(public_key: bytes) -> None:
    expected = _expected()
    trust = replace(
        expected.trust,
        run_receipt_authority_key_id=(
            "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()
        ),
    )
    changed = replace(expected, trust=trust)
    raw = _raw(changed)
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="small-order"):
        _verify(changed, raw=raw, signature=b"\0" * 64, public_key=public_key)


def test_noncanonical_signature_scalar_is_rejected() -> None:
    raw = _raw()
    signature = b"\0" * 32 + r6._ED25519_SUBGROUP_ORDER.to_bytes(32, "little")
    with pytest.raises(rr.Nano3FixtureRunReceiptV2Error, match="non-canonical"):
        _verify(raw=raw, signature=signature)
