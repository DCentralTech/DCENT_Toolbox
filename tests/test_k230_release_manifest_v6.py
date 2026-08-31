# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for the pure K230 release-manifest v6 verifier."""

from __future__ import annotations

import hashlib
import json
from dataclasses import fields, replace
from typing import Dict

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import k230_release_manifest_v6 as r6


NOW = 2_000_000_000
RELEASE_KEY = Ed25519PrivateKey.from_private_bytes(bytes([71]) * 32)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _public(key: Ed25519PrivateKey = RELEASE_KEY) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def _key_id(key: Ed25519PrivateKey = RELEASE_KEY) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _expected() -> r6.K230ReleaseManifestV6ExpectedBindings:
    return r6.K230ReleaseManifestV6ExpectedBindings(
        release_id="00000000-0000-4000-8000-000000000401",
        generation=2,
        phase=r6.K230_RELEASE_MANIFEST_V6_PHASE,
        trust=r6.K230ReleaseV6Trust(
            _sha("erase-trust-profile"),
            _key_id(),
        ),
        target=r6.K230ReleaseV6Target(
            "canaan",
            "nano3",
            "nano3-profile-r1",
            "nano3-rev-a",
            "nano3-unit-a",
            _sha("manufacturer-evidence"),
            _sha("nand-fingerprint"),
        ),
        artifacts=r6.K230ReleaseV6Artifacts(
            48 * 1024 * 1024,
            _sha("candidate-image"),
            128 * 1024 * 1024,
            _sha("rollback-image"),
            100 * 1024,
            _sha("loader"),
            _sha("recovery-set"),
        ),
        physical_evidence=r6.K230ReleaseV6PhysicalEvidence(
            _sha("qualification"),
            _sha("protected-proof"),
            _sha("measurement-summary"),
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
        ),
        execution=r6.K230ReleaseV6Execution(
            r6.K230_RELEASE_MANIFEST_V6_EXECUTION_PROFILE,
            _sha("write-plan"),
            r6.K230_RELEASE_MANIFEST_V6_WRITE_ORDER,
            r6.K230_RELEASE_MANIFEST_V6_DATA_POLICY,
        ),
        promotion=r6.K230ReleaseV6Promotion(
            1,
            _sha("predecessor-manifest"),
            _sha("predecessor-permit"),
            _sha("promotion-receipt"),
        ),
        approval=r6.K230ReleaseV6Approval(
            r6.K230_RELEASE_MANIFEST_V6_SCOPE,
            True,
            NOW - 10,
            NOW + 3_600,
        ),
    )


def _raw(expected: r6.K230ReleaseManifestV6ExpectedBindings | None = None) -> bytes:
    return r6.build_k230_release_manifest_v6(
        expected_bindings=expected or _expected()
    )


def _verify(
    expected: r6.K230ReleaseManifestV6ExpectedBindings | None = None,
    *,
    raw: bytes | None = None,
    signature: bytes | None = None,
    public_key: bytes | None = None,
    now: int = NOW,
) -> r6.K230ReleaseManifestV6Verification:
    expected = expected or _expected()
    raw = raw or _raw(expected)
    return r6.verify_k230_release_manifest_v6(
        record_bytes=raw,
        signature=signature or RELEASE_KEY.sign(raw),
        release_public_key=public_key or _public(),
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


def test_valid_release_verifies_signature_but_grants_no_runtime_authority() -> None:
    result = _verify()
    assert result.signature_verified is True
    assert result.exact_expected_bindings_verified is True
    assert result.promotion_projection_verified is True
    assert result.manifest_sha256 == hashlib.sha256(_raw()).hexdigest()
    for item in fields(result):
        if (
            item.name.endswith("_proven")
            or item.name.startswith("authorizes_")
            or item.name == "physical_evidence_files_reverified"
        ):
            assert getattr(result, item.name) is False
    assert result.device_contact == "none"


def test_builder_is_deterministic_and_parser_round_trips() -> None:
    first = _raw()
    second = _raw()
    assert first == second
    parsed = r6.parse_k230_release_manifest_v6(first)
    assert parsed.release_id == _expected().release_id
    assert parsed.generation == 2
    assert parsed.phase == r6.K230_RELEASE_MANIFEST_V6_PHASE


def test_complete_independent_expected_bindings_are_required() -> None:
    expected = _expected()
    raw = _raw(expected)
    changed = replace(
        expected,
        target=replace(expected.target, unit_asset_id="nano3-unit-b"),
    )
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="independent expected"):
        _verify(changed, raw=raw, signature=RELEASE_KEY.sign(raw))


def test_wrong_signature_and_public_key_fail() -> None:
    wrong = Ed25519PrivateKey.from_private_bytes(bytes([72]) * 32)
    raw = _raw()
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="detached signature"):
        _verify(raw=raw, signature=wrong.sign(raw))
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="key ID"):
        _verify(raw=raw, public_key=_public(wrong))


def test_validity_is_half_open() -> None:
    expected = _expected()
    _verify(expected, now=expected.approval.issued_at_utc)
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="not valid"):
        _verify(expected, now=expected.approval.valid_until_utc)


@pytest.mark.parametrize(
    "approval",
    (
        replace(_expected().approval, production_release_authorized=False),
        replace(_expected().approval, scope="wrong-release-scope"),
        replace(
            _expected().approval,
            valid_until_utc=(
                _expected().approval.issued_at_utc
                + r6.K230_RELEASE_MANIFEST_V6_MAX_VALIDITY_SECONDS
                + 1
            ),
        ),
    ),
)
def test_approval_scope_authorization_and_validity_are_fixed(
    approval: r6.K230ReleaseV6Approval,
) -> None:
    with pytest.raises(r6.K230ReleaseManifestV6Error):
        _raw(replace(_expected(), approval=approval))


@pytest.mark.parametrize(
    "execution",
    (
        replace(_expected().execution, write_order="active-a-before-recovery-b"),
        replace(_expected().execution, persistent_data_policy="erase-data"),
        replace(_expected().execution, plan_profile="generic-k230-write"),
    ),
)
def test_execution_policy_is_fixed(execution: r6.K230ReleaseV6Execution) -> None:
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="execution policy"):
        _raw(replace(_expected(), execution=execution))


def test_generation_must_be_exact_predecessor_plus_one() -> None:
    expected = _expected()
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="predecessor plus one"):
        _raw(
            replace(
                expected,
                promotion=replace(expected.promotion, predecessor_generation=2),
            )
        )


def test_physical_evidence_aliasing_is_rejected() -> None:
    expected = _expected()
    evidence = replace(
        expected.physical_evidence,
        thermal_soak_sha256=expected.physical_evidence.factory_restore_sha256,
    )
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="must be distinct"):
        _raw(replace(expected, physical_evidence=evidence))


def test_artifact_aliasing_and_zero_digests_are_rejected() -> None:
    expected = _expected()
    for artifacts in (
        replace(
            expected.artifacts,
            rollback_image_sha256=expected.artifacts.candidate_image_sha256,
        ),
        replace(expected.artifacts, loader_sha256="0" * 64),
    ):
        with pytest.raises(r6.K230ReleaseManifestV6Error):
            _raw(replace(expected, artifacts=artifacts))


@pytest.mark.parametrize(
    "transform",
    (
        lambda root: root.update({"unknown": True}),
        lambda root: root.update({"schema": "dcent.k230.release-manifest.v5"}),
        lambda root: root.update({"generation": 3}),
        lambda root: root.update({"release_id": "not-a-uuid"}),
    ),
)
def test_unknown_downgraded_or_malformed_records_fail(
    transform: object,
) -> None:
    root = _object(_raw())
    transform(root)  # type: ignore[operator]
    with pytest.raises(r6.K230ReleaseManifestV6Error):
        r6.parse_k230_release_manifest_v6(_encode(root))


@pytest.mark.parametrize(
    "raw",
    (
        b'{"schema":"dcent.k230.release-manifest.v6","schema":"x"}\n',
        b"{}",
        b'{"n":1.0}\n',
        b' {"n":1}\n',
        b"[[]]\n",
    ),
)
def test_parser_rejects_duplicate_float_noncanonical_and_nonobject(raw: bytes) -> None:
    with pytest.raises(r6.K230ReleaseManifestV6Error):
        r6.parse_k230_release_manifest_v6(raw)


def test_parser_rejects_oversize_before_json_work() -> None:
    raw = b"{" + b'"x":"' + b"a" * r6.K230_RELEASE_MANIFEST_V6_MAX_BYTES + b'"}\n'
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="bounded"):
        r6.parse_k230_release_manifest_v6(raw)


def test_small_order_public_key_and_noncanonical_signature_scalar_fail() -> None:
    identity = b"\x01" + b"\x00" * 31
    expected = _expected()
    forged_expected = replace(
        expected,
        trust=replace(
            expected.trust,
            release_authority_key_id="ed25519-sha256:"
            + hashlib.sha256(identity).hexdigest(),
        ),
    )
    raw = _raw(forged_expected)
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="small-order"):
        _verify(
            forged_expected,
            raw=raw,
            signature=identity + b"\x00" * 32,
            public_key=identity,
        )
    bad_signature = RELEASE_KEY.sign(_raw())[:32] + r6._ED25519_SUBGROUP_ORDER.to_bytes(
        32, "little"
    )
    with pytest.raises(r6.K230ReleaseManifestV6Error, match="scalar"):
        _verify(signature=bad_signature)
