# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for Nano 3 protected-coexistence evidence v2."""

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
from dcent_toolbox.core import nano3_protected_coexistence_evidence_v2 as ev
from dcent_toolbox.core import nano3_protected_coexistence_proof_v3 as pc3


NOW = 2_000_000_000
KEY = Ed25519PrivateKey.from_private_bytes(bytes([71]) * 32)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _public(key: Ed25519PrivateKey = KEY) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _key_id(key: Ed25519PrivateKey = KEY) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _items() -> tuple[ev.Nano3ProtectedEvidenceV2Item, ...]:
    schema = ev.NANO3_PROTECTED_EVIDENCE_V2_ITEM_SCHEMA
    return (
        ev.Nano3ProtectedEvidenceV2BootIdentity(
            schema,
            "boot-identity",
            "00000000-0000-4000-8000-000000000401",
            "00000000-0000-4000-8000-000000000407",
            NOW - 800,
            "5.10.4-k230-dcent",
            "rootfs_1",
        ),
        ev.Nano3ProtectedEvidenceV2MiningShareWindow(
            schema,
            "mining-share-window",
            "00000000-0000-4000-8000-000000000402",
            NOW - 700,
            NOW - 100,
            3,
            0,
            0,
            4_000_000_000_000,
        ),
        ev.Nano3ProtectedEvidenceV2PayoutValidation(
            schema,
            "payout-address-validation",
            "00000000-0000-4000-8000-000000000403",
            NOW - 600,
            "configured-payout-descriptor-sha256",
            _sha("payout-descriptor-without-secret"),
            True,
        ),
        ev.Nano3ProtectedEvidenceV2PostHashSsh(
            schema,
            "post-hash-ssh-management",
            "00000000-0000-4000-8000-000000000404",
            NOW - 99,
            True,
        ),
        ev.Nano3ProtectedEvidenceV2StockRuntime(
            schema,
            "stock-btcminer-runtime",
            "00000000-0000-4000-8000-000000000405",
            NOW - 750,
            _sha("btcminer"),
            "root",
            True,
            True,
        ),
        ev.Nano3ProtectedEvidenceV2ThermalFan(
            schema,
            "thermal-fan-snapshot",
            "00000000-0000-4000-8000-000000000406",
            NOW - 99,
            2_200,
            70_000,
            85_000,
        ),
    )


def _expected() -> ev.Nano3ProtectedEvidenceV2ExpectedBindings:
    items = _items()
    manifest = ev.build_nano3_protected_evidence_v2_manifest(
        bundle_id="00000000-0000-4000-8000-000000000408",
        items=items,
    )
    digests = {item.evidence_type: item.sha256 for item in manifest.items}
    summary = pc3.Nano3ProtectedV3RunSummary(
        pc3.NANO3_PROTECTED_COEXISTENCE_RUN_SUMMARY_V2_SCHEMA,
        "nano3-fixture-run-v2",
        40,
        41,
        items[0].boot_id,  # type: ignore[union-attr]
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
        hashlib.sha256(
            ev.canonical_nano3_protected_evidence_v2_manifest_bytes(manifest)
        ).hexdigest(),
        digests["boot-identity"],
        digests["mining-share-window"],
        digests["payout-address-validation"],
        digests["post-hash-ssh-management"],
        digests["stock-btcminer-runtime"],
        digests["thermal-fan-snapshot"],
        pc3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_OUTCOME,
        True,
    )
    return ev.Nano3ProtectedEvidenceV2ExpectedBindings(
        "00000000-0000-4000-8000-000000000408",
        ev.Nano3ProtectedEvidenceV2Trust(_sha("trust"), _key_id()),
        rr.Nano3FixtureRunReceiptV2Release(
            _sha("candidate-manifest"),
            _sha("permit"),
            _sha("qualification"),
            _sha("candidate"),
        ),
        pc3.Nano3ProtectedV3Target(
            "canaan",
            "nano3",
            "nano3-profile-r1",
            "nano3-rev-a",
            "nano3-unit-r3",
            _sha("manufacturer-evidence"),
            _sha("fingerprint"),
        ),
        pc3.Nano3ProtectedV3Fixture(
            "fixture-r3",
            "station-r3",
            "controller-r3",
            _sha("controller"),
            "charger-r3",
            _sha("charger"),
            "cable-r3",
            _sha("cable"),
        ),
        rr.Nano3FixtureRunReceiptV2Session(
            "00000000-0000-4000-8000-000000000409",
            "00000000-0000-4000-8000-000000000410",
            _sha("host-challenge"),
            _sha("operation-nonce"),
        ),
        summary,
        *items,
        manifest,
    )


def _raw(expected: ev.Nano3ProtectedEvidenceV2ExpectedBindings | None = None) -> bytes:
    return ev.build_nano3_protected_evidence_v2(expected_bindings=expected or _expected())


def _verify(
    expected: ev.Nano3ProtectedEvidenceV2ExpectedBindings | None = None,
    *,
    raw: bytes | None = None,
    signature: bytes | None = None,
    public_key: bytes | None = None,
    now: int = NOW,
) -> ev.Nano3ProtectedEvidenceV2Verification:
    expected = expected or _expected()
    raw = raw or _raw(expected)
    return ev.verify_nano3_protected_evidence_v2(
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


def test_valid_bundle_reverifies_manifest_and_six_items_without_authority() -> None:
    result = _verify()
    assert result.signature_verified is True
    assert result.exact_expected_bindings_verified is True
    assert result.manifest_and_six_items_reverified is True
    assert result.run_summary_semantics_verified is True
    assert set(result.item_sha256_by_type) == set(ev.NANO3_PROTECTED_EVIDENCE_V2_TYPES)
    positive = {
        "signature_verified",
        "exact_expected_bindings_verified",
        "manifest_and_six_items_reverified",
        "run_summary_semantics_verified",
    }
    for item in fields(result):
        if item.name not in positive and (
            item.type is bool or item.name.startswith("authorizes_")
        ):
            assert getattr(result, item.name) is False
    assert result.device_contact == "none"


def test_builder_manifest_and_item_bytes_are_deterministic() -> None:
    expected = _expected()
    assert _raw(expected) == _raw(expected)
    assert expected.manifest == ev.build_nano3_protected_evidence_v2_manifest(
        bundle_id=expected.bundle_id,
        items=ev._items(expected),
    )


@pytest.mark.parametrize(
    ("name", "field", "value"),
    (
        ("mining_share_window", "accepted_share_delta", 1),
        ("payout_address_validation", "payout_address_valid", False),
        ("post_hash_ssh_management", "ssh_responsive_after_hashing", False),
        ("stock_btcminer_runtime", "stock_btcminer_owner_confirmed", False),
        ("thermal_fan_snapshot", "fan_rpm", 0),
    ),
)
def test_each_positive_observation_fails_closed(name: str, field: str, value: object) -> None:
    expected = _expected()
    changed = replace(getattr(expected, name), **{field: value})
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error):
        _raw(replace(expected, **{name: changed}))


def test_manifest_and_run_summary_digest_mismatches_fail() -> None:
    expected = _expected()
    bad_ref = replace(expected.manifest.items[0], sha256=_sha("spliced"))
    manifest = replace(
        expected.manifest,
        items=(bad_ref, *expected.manifest.items[1:]),
    )
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="manifest"):
        _raw(replace(expected, manifest=manifest))
    summary = replace(expected.run_summary, boot_identity_sha256=_sha("spliced"))
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="digests"):
        _raw(replace(expected, run_summary=summary))


def test_complete_independent_expected_binding_mismatch_fails() -> None:
    expected = _expected()
    changed = replace(expected, target=replace(expected.target, hardware_revision="rev-b"))
    raw = _raw(expected)
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="independent expected"):
        _verify(changed, raw=raw, signature=KEY.sign(raw))


def test_wrong_signature_wrong_key_and_pre_run_verification_fail() -> None:
    raw = _raw()
    other = Ed25519PrivateKey.from_private_bytes(bytes([72]) * 32)
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="signature"):
        _verify(raw=raw, signature=other.sign(raw))
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="key ID"):
        _verify(raw=raw, public_key=_public(other), signature=other.sign(raw))
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="precedes"):
        _verify(now=NOW - 101)


def test_parser_rejects_wrong_schema_role_type_and_secret_bearing_method() -> None:
    for path, value in (
        (("schema",), "dcent.nano3.protected-coexistence-evidence.v1"),
        (("signer", "role"), "fixture"),
        (("boot_identity", "evidence_type"), "thermal-fan-snapshot"),
        (("payout_address_validation", "validation_method"), "plaintext-address"),
    ):
        record = _object(_raw())
        if len(path) == 1:
            record[path[0]] = value
        else:
            nested = record[path[0]]
            assert isinstance(nested, dict)
            nested[path[1]] = value
        with pytest.raises(ev.Nano3ProtectedEvidenceV2Error):
            ev.parse_nano3_protected_evidence_v2(_encode(record))


def test_parser_rejects_duplicate_float_unicode_depth_unknown_and_zero_digest() -> None:
    raw = _raw()
    malformed = (
        raw.replace(b'{"boot_identity":', b'{"schema":"x","boot_identity":', 1),
        raw.replace(b'"fan_rpm":2200', b'"fan_rpm":22.00'),
        raw.replace(b"station-r3", "statión-r3".encode()),
        b'{"a":' * 19 + b"0" + b"}" * 19,
        raw.replace(_sha("candidate-manifest").encode(), b"0" * 64),
    )
    for value in malformed:
        with pytest.raises(ev.Nano3ProtectedEvidenceV2Error):
            ev.parse_nano3_protected_evidence_v2(value)
    record = _object(raw)
    record["extra"] = True
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="fields differ"):
        ev.parse_nano3_protected_evidence_v2(_encode(record))


def test_parser_rejects_mutable_oversized_and_noncanonical_input() -> None:
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error):
        ev.parse_nano3_protected_evidence_v2(bytearray(_raw()))  # type: ignore[arg-type]
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error):
        ev.parse_nano3_protected_evidence_v2(
            b"x" * (ev.NANO3_PROTECTED_EVIDENCE_V2_MAX_BYTES + 1)
        )
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="canonical"):
        ev.parse_nano3_protected_evidence_v2(_raw().replace(b":", b": ", 1))


@pytest.mark.parametrize("public_key", (b"\x01" + b"\0" * 31, b"\0" * 32))
def test_small_order_evidence_keys_are_rejected(public_key: bytes) -> None:
    expected = _expected()
    trust = replace(
        expected.trust,
        evidence_authority_key_id="ed25519-sha256:" + hashlib.sha256(public_key).hexdigest(),
    )
    changed = replace(expected, trust=trust)
    raw = _raw(changed)
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="small-order"):
        _verify(changed, raw=raw, signature=b"\0" * 64, public_key=public_key)


def test_noncanonical_signature_scalar_is_rejected() -> None:
    raw = _raw()
    signature = b"\0" * 32 + r6._ED25519_SUBGROUP_ORDER.to_bytes(32, "little")
    with pytest.raises(ev.Nano3ProtectedEvidenceV2Error, match="non-canonical"):
        _verify(raw=raw, signature=signature)
