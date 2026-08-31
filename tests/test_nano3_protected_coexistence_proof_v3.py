# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from dataclasses import fields, replace
from typing import Dict

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_protected_coexistence_proof_v3 as p3


NOW = 2_000_100_000
SAFETY_KEY = Ed25519PrivateKey.from_private_bytes(bytes([81]) * 32)
RUN_KEY = Ed25519PrivateKey.from_private_bytes(bytes([82]) * 32)


def _public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def _key_id(key: Ed25519PrivateKey) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def _expected() -> p3.Nano3ProtectedCoexistenceProofV3ExpectedBindings:
    run = p3.Nano3ProtectedV3RunSummary(
        p3.NANO3_PROTECTED_COEXISTENCE_RUN_SUMMARY_V2_SCHEMA,
        "nano3-fixture-run-v2",
        40,
        41,
        "00000000-0000-4000-8000-000000000101",
        "5.10.4-k230-dcent",
        "rootfs_1",
        _sha("btcminer-executable"),
        "root",
        True,
        True,
        NOW - 610,
        NOW - 10,
        3,
        0,
        0,
        4_000_000_000_000,
        True,
        2_200,
        70_000,
        85_000,
        _sha("proof-evidence-manifest"),
        _sha("boot-identity"),
        _sha("mining-share-window"),
        _sha("payout-address-validation"),
        _sha("post-hash-ssh-management"),
        _sha("stock-btcminer-runtime"),
        _sha("thermal-fan-snapshot"),
        p3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_OUTCOME,
        True,
    )
    return p3.Nano3ProtectedCoexistenceProofV3ExpectedBindings(
        "00000000-0000-4000-8000-000000000102",
        p3.Nano3ProtectedV3Trust(
            _sha("admitted-trust-profile"),
            _key_id(SAFETY_KEY),
            _key_id(RUN_KEY),
        ),
        p3.Nano3ProtectedV3Promotion(
            _sha("candidate-manifest"),
            _sha("deployment-permit"),
            _sha("production-qualification"),
            _sha("candidate-image"),
            _sha("post-run-receipt"),
        ),
        p3.Nano3ProtectedV3Target(
            "canaan",
            "nano3",
            "nano3-kdimg-r1",
            "nano3-pcb-r1",
            "DC-N3-UNIT-0001",
            _sha("manufacturer-evidence"),
            _sha("nand-fingerprint"),
        ),
        p3.Nano3ProtectedV3Fixture(
            "fixture-r3-a",
            "station-r3-a",
            "controller-r3-a",
            _sha("controller-firmware"),
            "charger-r3-a",
            _sha("charger-identity"),
            "cable-r3-a",
            _sha("cable-identity"),
        ),
        run,
        p3.Nano3ProtectedV3Approval(
            p3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCOPE,
            True,
            NOW - 9,
            NOW + 600,
        ),
    )


def _raw(
    expected: p3.Nano3ProtectedCoexistenceProofV3ExpectedBindings | None = None,
    *,
    run_key: Ed25519PrivateKey = RUN_KEY,
    run_signature: bytes | None = None,
) -> bytes:
    expected = expected or _expected()
    summary = p3.canonical_nano3_protected_coexistence_run_summary_v2_bytes(
        expected.run_summary
    )
    return p3.build_nano3_protected_coexistence_proof_v3(
        expected_bindings=expected,
        run_signature=run_signature or run_key.sign(summary),
        run_public_key=_public(run_key),
    )


def _verify(
    expected: p3.Nano3ProtectedCoexistenceProofV3ExpectedBindings | None = None,
    *,
    raw: bytes | None = None,
    signature: bytes | None = None,
    safety_public_key: bytes | None = None,
    now: int = NOW,
) -> p3.Nano3ProtectedCoexistenceProofV3Verification:
    expected = expected or _expected()
    raw = raw or _raw(expected)
    return p3.verify_nano3_protected_coexistence_proof_v3(
        record_bytes=raw,
        signature=signature or SAFETY_KEY.sign(raw),
        safety_public_key=safety_public_key or _public(SAFETY_KEY),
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


def test_valid_proof_verifies_two_signatures_but_grants_no_authority() -> None:
    result = _verify()
    assert result.safety_signature_verified is True
    assert result.run_signature_verified is True
    assert result.exact_expected_bindings_verified is True
    assert result.independent_roles_verified is True
    assert result.proof_sha256 == hashlib.sha256(_raw()).hexdigest()
    for item in fields(result):
        if (
            item.name.endswith("_proven")
            or item.name.startswith("authorizes_")
            or item.name.endswith("_file_reverified")
            or item.name == "evidence_files_reverified"
        ):
            assert getattr(result, item.name) is False
    assert result.device_contact == "none"


def test_builder_is_deterministic_and_parser_round_trips() -> None:
    assert _raw() == _raw()
    parsed = p3.parse_nano3_protected_coexistence_proof_v3(_raw())
    assert parsed.proof_id == _expected().proof_id
    assert parsed.run_summary.receipt_counter == 41
    assert parsed.run_summary.accepted_share_delta == 3


def test_complete_independent_expected_bindings_are_required() -> None:
    expected = _expected()
    raw = _raw(expected)
    changed = replace(
        expected,
        target=replace(expected.target, hardware_revision="nano3-pcb-r2"),
    )
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="independent"):
        _verify(changed, raw=raw, signature=SAFETY_KEY.sign(raw))


def test_outer_and_run_signatures_are_both_verified() -> None:
    raw = _raw()
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="safety detached"):
        _verify(raw=raw, signature=SAFETY_KEY.sign(b"wrong-proof"))

    bad_run_raw = _raw(run_signature=RUN_KEY.sign(b"wrong-run-summary"))
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="run-receipt summary"):
        _verify(raw=bad_run_raw, signature=SAFETY_KEY.sign(bad_run_raw))


def test_safety_and_run_roles_must_use_distinct_keys() -> None:
    expected = _expected()
    changed = replace(
        expected,
        trust=replace(
            expected.trust,
            run_receipt_authority_key_id=_key_id(SAFETY_KEY),
        ),
    )
    summary = p3.canonical_nano3_protected_coexistence_run_summary_v2_bytes(
        changed.run_summary
    )
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="must differ"):
        p3.build_nano3_protected_coexistence_proof_v3(
            expected_bindings=changed,
            run_signature=SAFETY_KEY.sign(summary),
            run_public_key=_public(SAFETY_KEY),
        )


@pytest.mark.parametrize("now", (NOW - 9, NOW + 599))
def test_validity_is_half_open_for_valid_instants(now: int) -> None:
    assert _verify(now=now).verification_time_utc == now


@pytest.mark.parametrize("now", (NOW - 10, NOW + 600))
def test_validity_rejects_instants_outside_half_open_window(now: int) -> None:
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="not valid"):
        _verify(now=now)


def test_counter_must_be_exact_predecessor_plus_one() -> None:
    expected = _expected()
    changed = replace(
        expected,
        run_summary=replace(expected.run_summary, receipt_counter=42),
    )
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="plus one"):
        _raw(changed)


@pytest.mark.parametrize(
    "field_name",
    (
        "stock_btcminer_owner_confirmed",
        "dcentrald_autostart_disabled",
        "ssh_responsive_after_hashing",
        "durable_log_committed",
    ),
)
def test_mandatory_run_claims_cannot_be_false(field_name: str) -> None:
    expected = _expected()
    changed = replace(
        expected,
        run_summary=replace(expected.run_summary, **{field_name: False}),
    )
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="must all be true"):
        _raw(changed)


def test_run_duration_and_quality_bounds_fail_closed() -> None:
    expected = _expected()
    short = replace(
        expected,
        run_summary=replace(
            expected.run_summary,
            observation_started_at_utc=expected.run_summary.observation_ended_at_utc - 299,
        ),
    )
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="duration"):
        _raw(short)

    low_hashrate = replace(
        expected,
        run_summary=replace(expected.run_summary, hashrate_hs=999_999_999_999),
    )
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="integer bound"):
        _raw(low_hashrate)


def test_evidence_digests_must_be_distinct() -> None:
    expected = _expected()
    changed = replace(
        expected,
        run_summary=replace(
            expected.run_summary,
            thermal_fan_snapshot_sha256=expected.run_summary.boot_identity_sha256,
        ),
    )
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="digests"):
        _raw(changed)


def test_approval_validity_is_bounded_to_seven_days() -> None:
    expected = _expected()
    changed = replace(
        expected,
        approval=replace(
            expected.approval,
            expires_at_utc=(
                expected.approval.issued_at_utc
                + p3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_MAX_VALIDITY_SECONDS
                + 1
            ),
        ),
    )
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="seven days"):
        _raw(changed)


def test_noncanonical_duplicate_unknown_float_and_zero_digest_are_rejected() -> None:
    raw = _raw()
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="canonical"):
        p3.parse_nano3_protected_coexistence_proof_v3(raw.replace(b'"proof_id":', b'"proof_id": ', 1))

    duplicated = raw.replace(b'"schema":', b'"schema":"duplicate","schema":', 1)
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="duplicate"):
        p3.parse_nano3_protected_coexistence_proof_v3(duplicated)

    value = _object(raw)
    value["unknown"] = True
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="fields"):
        p3.parse_nano3_protected_coexistence_proof_v3(_encode(value))

    floating = raw.replace(b'"fan_rpm":2200', b'"fan_rpm":2200.0', 1)
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="floating"):
        p3.parse_nano3_protected_coexistence_proof_v3(floating)

    value = _object(raw)
    promotion = value["promotion"]
    assert isinstance(promotion, dict)
    promotion["candidate_image_sha256"] = "0" * 64
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="zero"):
        p3.parse_nano3_protected_coexistence_proof_v3(_encode(value))


@pytest.mark.parametrize("bad_key", (b"\x00" * 32, b"\x01" + b"\x00" * 31))
def test_small_order_safety_public_keys_are_rejected(bad_key: bytes) -> None:
    raw = _raw()
    with pytest.raises(p3.Nano3ProtectedCoexistenceProofV3Error, match="admission"):
        _verify(raw=raw, signature=SAFETY_KEY.sign(raw), safety_public_key=bad_key)
