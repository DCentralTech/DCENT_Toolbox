# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import copy
import hashlib
import inspect
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core.nano3_fixture_attestation import (
    NANO3_FIXTURE_BOUNDARY_ATTESTATION_SCHEMA,
    NANO3_FIXTURE_DEVICE_IDENTITY_METHOD,
    NANO3_FIXTURE_DEVICE_IDENTITY_PREIMAGE_SCOPE,
    NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS,
    NANO3_FIXTURE_RUN_RECEIPT_SCHEMA,
    MAX_NANO3_FIXTURE_RECEIPT_FUTURE_SKEW_S,
    MAX_NANO3_FIXTURE_RECEIPT_LIVE_AGE_S,
    Nano3FixtureAttestationError,
    Nano3FixtureBoundaryExpectedBindings,
    Nano3FixtureBoundaryVerification,
    Nano3FixtureEvidenceBinding,
    Nano3FixtureGlobalConsumption,
    Nano3FixtureIdentity,
    Nano3FixturePermitBindings,
    Nano3FixtureRecoveryBindings,
    Nano3FixtureReleaseBindings,
    Nano3FixtureRunExpectedBindings,
    Nano3FixtureRunLog,
    Nano3FixtureRunReceiptVerification,
    Nano3FixtureRunTiming,
    Nano3FixtureSession,
    Nano3FixtureUnitIdentity,
    canonical_nano3_fixture_boundary_attestation_bytes,
    canonical_nano3_fixture_run_receipt_bytes,
    parse_nano3_fixture_boundary_attestation,
    parse_nano3_fixture_run_receipt,
    verify_nano3_fixture_boundary_attestation,
    verify_nano3_fixture_run_receipt,
)


# RFC 8032 test-vector seed/public key. Tests load fixed bytes and never
# generate or persist a fixture key.
_FIXTURE_PRIVATE_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
_FIXTURE_PUBLIC_KEY = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
_FIXTURE_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(_FIXTURE_PRIVATE_SEED)
_FIXTURE_KEY_ID = "ed25519-sha256:" + hashlib.sha256(_FIXTURE_PUBLIC_KEY).hexdigest()

_ISSUED_AT = 2_000_000_000
_ATTESTATION_ID = "10000000-0000-4000-8000-000000000001"
_SESSION_ID = "20000000-0000-4000-8000-000000000002"
_RECEIPT_ID = "30000000-0000-4000-8000-000000000003"
_BOOT_ID = "40000000-0000-4000-8000-000000000004"
_RECEIPT_VERIFIED_AT = _ISSUED_AT + 200


def _fixture_record() -> dict[str, object]:
    return {
        "asset_id": "fixture-avalon-001",
        "fixture_key_id": _FIXTURE_KEY_ID,
        "controller_firmware_sha256": "1" * 64,
        "counter_namespace": "nano3-production-counter-01",
    }


def _session_record() -> dict[str, object]:
    return {
        "session_id": _SESSION_ID,
        "session_counter": 42,
        "host_challenge": "2" * 64,
    }


def _release_record() -> dict[str, object]:
    return {
        "manifest_sha256": "3" * 64,
        "image_sha256": "4" * 64,
        "qualification_record_sha256": "5" * 64,
    }


def _permit_record() -> dict[str, object]:
    return {
        "permit_id": "permit-20260822-001",
        "permit_sha256": "6" * 64,
        "operation_nonce": "7" * 64,
    }


def _recovery_record() -> dict[str, object]:
    return {
        "recovery_capsule_sha256": "9" * 64,
        "recovery_medium_receipt_sha256": "a" * 64,
    }


def _global_consumption_record() -> dict[str, object]:
    return {
        "request_sha256": "b" * 64,
        "receipt_sha256": "c" * 64,
        "authority_domain": "dcent-global-permit-consumption-v1",
        "authority_counter": 700,
        "outcome": "consumed",
        "durable_commit": True,
    }


def _unit_record() -> dict[str, object]:
    return {
        "unit_asset_id": "nano3-asset-001",
        "device_identity_method": NANO3_FIXTURE_DEVICE_IDENTITY_METHOD,
        "device_identity_preimage_scope": (NANO3_FIXTURE_DEVICE_IDENTITY_PREIMAGE_SCOPE),
        "device_identity_digest": "8" * 64,
    }


def _boundary_record() -> dict[str, object]:
    return {
        "schema": NANO3_FIXTURE_BOUNDARY_ATTESTATION_SCHEMA,
        "attestation_id": _ATTESTATION_ID,
        "fixture": _fixture_record(),
        "session": _session_record(),
        "release": _release_record(),
        "permit": _permit_record(),
        "recovery": _recovery_record(),
        "global_consumption": _global_consumption_record(),
        "unit": _unit_record(),
        "validity": {
            "issued_at_utc": _ISSUED_AT,
            "expires_at_utc": _ISSUED_AT + 30,
        },
        "safety_state": {
            "independent_interlock_armed": True,
            "hash_power_contactor_open": True,
            "contactor_edm_healthy": True,
            "e_stop_healthy": True,
            "permit_consumed": True,
        },
        "signer": {
            "algorithm": "ed25519",
            "fixture_key_id": _FIXTURE_KEY_ID,
            "detached": True,
        },
    }


def _boundary_bytes(record: dict[str, object] | None = None) -> bytes:
    return canonical_nano3_fixture_boundary_attestation_bytes(
        _boundary_record() if record is None else record
    )


def _sign(payload: bytes) -> bytes:
    return _FIXTURE_PRIVATE_KEY.sign(payload)


def _expected_boundary() -> Nano3FixtureBoundaryExpectedBindings:
    return Nano3FixtureBoundaryExpectedBindings(
        fixture=Nano3FixtureIdentity(
            asset_id="fixture-avalon-001",
            fixture_key_id=_FIXTURE_KEY_ID,
            controller_firmware_sha256="1" * 64,
            counter_namespace="nano3-production-counter-01",
        ),
        session=Nano3FixtureSession(
            session_id=_SESSION_ID,
            session_counter=42,
            host_challenge="2" * 64,
        ),
        minimum_session_counter_exclusive=41,
        release=Nano3FixtureReleaseBindings(
            manifest_sha256="3" * 64,
            image_sha256="4" * 64,
            qualification_record_sha256="5" * 64,
        ),
        permit=Nano3FixturePermitBindings(
            permit_id="permit-20260822-001",
            permit_sha256="6" * 64,
            operation_nonce="7" * 64,
        ),
        recovery=Nano3FixtureRecoveryBindings(
            recovery_capsule_sha256="9" * 64,
            recovery_medium_receipt_sha256="a" * 64,
        ),
        global_consumption=Nano3FixtureGlobalConsumption(
            request_sha256="b" * 64,
            receipt_sha256="c" * 64,
            authority_domain="dcent-global-permit-consumption-v1",
            authority_counter=700,
            outcome="consumed",
            durable_commit=True,
        ),
        minimum_global_authority_counter_exclusive=699,
        unit=Nano3FixtureUnitIdentity(
            unit_asset_id="nano3-asset-001",
            device_identity_method=NANO3_FIXTURE_DEVICE_IDENTITY_METHOD,
            device_identity_preimage_scope=(NANO3_FIXTURE_DEVICE_IDENTITY_PREIMAGE_SCOPE),
            device_identity_digest="8" * 64,
        ),
    )


def _verify_boundary(
    record: dict[str, object] | None = None,
    *,
    expected: Nano3FixtureBoundaryExpectedBindings | None = None,
    verification_time_utc: int = _ISSUED_AT + 10,
):
    payload = _boundary_bytes(record)
    return verify_nano3_fixture_boundary_attestation(
        record_bytes=payload,
        signature=_sign(payload),
        fixture_public_key=_FIXTURE_PUBLIC_KEY,
        expected_bindings=_expected_boundary() if expected is None else expected,
        verification_time_utc=verification_time_utc,
    )


def _run_timing() -> Nano3FixtureRunTiming:
    return Nano3FixtureRunTiming(
        boot_id=_BOOT_ID,
        first_erase_at_utc=_ISSUED_AT + 15,
        observation_started_at_utc=_ISSUED_AT + 60,
        observation_ended_at_utc=_ISSUED_AT + 180,
        receipt_issued_at_utc=_ISSUED_AT + 190,
    )


def _evidence_bindings() -> tuple[Nano3FixtureEvidenceBinding, ...]:
    bindings = []
    for index, evidence_type in enumerate(sorted(NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS), start=1):
        bindings.append(
            Nano3FixtureEvidenceBinding(
                evidence_type=evidence_type,
                evidence_id=f"fixture-evidence-{index}",
                sha256=f"{index:x}" * 64,
                size_bytes=100 + index,
                acquisition_source_label=NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS[evidence_type],
            )
        )
    return tuple(bindings)


def _run_log() -> Nano3FixtureRunLog:
    return Nano3FixtureRunLog(
        counter_domain="dcent-fixture-run-receipt-v1",
        receipt_counter=900,
        outcome="completed",
        durable_log_committed=True,
    )


def _receipt_record(boundary_sha256: str) -> dict[str, object]:
    run = _run_timing()
    return {
        "schema": NANO3_FIXTURE_RUN_RECEIPT_SCHEMA,
        "receipt_id": _RECEIPT_ID,
        "fixture": _fixture_record(),
        "session": _session_record(),
        "release": _release_record(),
        "permit": _permit_record(),
        "recovery": _recovery_record(),
        "global_consumption": _global_consumption_record(),
        "unit": _unit_record(),
        "boundary": {
            "attestation_id": _ATTESTATION_ID,
            "attestation_sha256": boundary_sha256,
        },
        "run": run.__dict__,
        "run_log": _run_log().__dict__,
        "evidence": [item.__dict__ for item in _evidence_bindings()],
        "signer": {
            "algorithm": "ed25519",
            "fixture_key_id": _FIXTURE_KEY_ID,
            "detached": True,
        },
    }


def _verified_boundary_and_receipt():
    boundary = _verify_boundary()
    record = _receipt_record(boundary.attestation_sha256)
    return boundary, record


def _expected_run(
    *,
    boundary_sha256: str | None = None,
    run: Nano3FixtureRunTiming | None = None,
    run_log: Nano3FixtureRunLog | None = None,
    minimum_run_receipt_counter_exclusive: int = 899,
    evidence: tuple[Nano3FixtureEvidenceBinding, ...] | None = None,
) -> Nano3FixtureRunExpectedBindings:
    return Nano3FixtureRunExpectedBindings(
        fixture_key_id=_FIXTURE_KEY_ID,
        boundary_attestation_sha256=(
            hashlib.sha256(_boundary_bytes()).hexdigest()
            if boundary_sha256 is None
            else boundary_sha256
        ),
        run=_run_timing() if run is None else run,
        run_log=_run_log() if run_log is None else run_log,
        minimum_run_receipt_counter_exclusive=(minimum_run_receipt_counter_exclusive),
        evidence=_evidence_bindings() if evidence is None else evidence,
    )


def _verify_receipt(
    record: dict[str, object] | None = None,
    *,
    expected: Nano3FixtureRunExpectedBindings | None = None,
    boundary_verification_time_utc: int = _ISSUED_AT + 10,
    verification_time_utc: int = _RECEIPT_VERIFIED_AT,
):
    boundary, default_record = _verified_boundary_and_receipt()
    selected = default_record if record is None else record
    payload = canonical_nano3_fixture_run_receipt_bytes(selected)
    boundary_payload = _boundary_bytes()
    return verify_nano3_fixture_run_receipt(
        record_bytes=payload,
        signature=_sign(payload),
        fixture_public_key=_FIXTURE_PUBLIC_KEY,
        boundary_record_bytes=boundary_payload,
        boundary_signature=_sign(boundary_payload),
        boundary_expected_bindings=_expected_boundary(),
        boundary_verification_time_utc=boundary_verification_time_utc,
        verification_time_utc=verification_time_utc,
        expected_bindings=_expected_run(boundary_sha256=boundary.attestation_sha256)
        if expected is None
        else expected,
    )


def _boundary_reverification_kwargs(
    *,
    verification_time_utc: int = _ISSUED_AT + 10,
    receipt_verification_time_utc: int = _RECEIPT_VERIFIED_AT,
) -> dict[str, object]:
    boundary_payload = _boundary_bytes()
    return {
        "boundary_record_bytes": boundary_payload,
        "boundary_signature": _sign(boundary_payload),
        "boundary_expected_bindings": _expected_boundary(),
        "boundary_verification_time_utc": verification_time_utc,
        "verification_time_utc": receipt_verification_time_utc,
    }


def test_boundary_real_signature_and_explicitly_non_authorizing_result() -> None:
    verification = _verify_boundary()

    assert verification.session_counter_persistence_proven is False
    assert verification.global_consumption_authority_signature_verified is False
    assert verification.global_authority_counter_persistence_proven is False
    assert verification.exact_unit_cryptographically_proven is False
    assert verification.physical_state_proven is False
    assert verification.trusted_time_proven is False
    assert verification.authorizes_device_contact is False
    assert verification.authorizes_erase is False
    assert verification.device_contact == "none"


def test_boundary_parser_rejects_noncanonical_json() -> None:
    payload = _boundary_bytes() + b"\n"
    with pytest.raises(Nano3FixtureAttestationError, match="not canonical"):
        parse_nano3_fixture_boundary_attestation(payload)


def test_boundary_parser_rejects_duplicate_keys() -> None:
    payload = _boundary_bytes().replace(
        b'"schema":',
        b'"schema":"dcent.nano3.fixture-boundary-attestation.v1","schema":',
        1,
    )
    with pytest.raises(Nano3FixtureAttestationError, match="repeats JSON key"):
        parse_nano3_fixture_boundary_attestation(payload)


def test_boundary_parser_rejects_non_integer_number() -> None:
    payload = _boundary_bytes().replace(b'"session_counter":42', b'"session_counter":42.0')
    with pytest.raises(Nano3FixtureAttestationError, match="non-integer"):
        parse_nano3_fixture_boundary_attestation(payload)


def test_boundary_parser_rejects_unknown_root_key() -> None:
    record = _boundary_record()
    record["extra"] = True
    with pytest.raises(Nano3FixtureAttestationError, match="keys mismatch"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


def test_boundary_parser_rejects_unknown_schema() -> None:
    record = _boundary_record()
    record["schema"] = "dcent.nano3.fixture-boundary-attestation.v2"
    with pytest.raises(Nano3FixtureAttestationError, match="unsupported"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


def test_boundary_parser_rejects_zero_challenge() -> None:
    record = _boundary_record()
    record["session"]["host_challenge"] = "0" * 64  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="nonzero"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


def test_boundary_parser_rejects_zero_session_counter() -> None:
    record = _boundary_record()
    record["session"]["session_counter"] = 0  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="session_counter"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


def test_boundary_parser_rejects_ttl_above_30_seconds() -> None:
    record = _boundary_record()
    record["validity"]["expires_at_utc"] = _ISSUED_AT + 31  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="TTL"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


@pytest.mark.parametrize(
    "state_field",
    (
        "independent_interlock_armed",
        "hash_power_contactor_open",
        "contactor_edm_healthy",
        "e_stop_healthy",
        "permit_consumed",
    ),
)
def test_boundary_parser_requires_every_safety_state_true(state_field: str) -> None:
    record = _boundary_record()
    record["safety_state"][state_field] = False  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match=state_field):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


def test_boundary_parser_rejects_unadmitted_device_identity_method() -> None:
    record = _boundary_record()
    record["unit"]["device_identity_method"] = "operator-label-v1"  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="not admitted"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


def test_boundary_parser_rejects_unadmitted_device_identity_preimage_scope() -> None:
    record = _boundary_record()
    record["unit"]["device_identity_preimage_scope"] = (  # type: ignore[index]
        "global-device-identity-v1"
    )
    with pytest.raises(Nano3FixtureAttestationError, match="preimage_scope"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


@pytest.mark.parametrize(
    "path",
    (
        ("fixture", "controller_firmware_sha256"),
        ("release", "manifest_sha256"),
        ("release", "image_sha256"),
        ("release", "qualification_record_sha256"),
        ("permit", "permit_sha256"),
        ("permit", "operation_nonce"),
        ("recovery", "recovery_capsule_sha256"),
        ("recovery", "recovery_medium_receipt_sha256"),
        ("global_consumption", "request_sha256"),
        ("global_consumption", "receipt_sha256"),
        ("unit", "device_identity_digest"),
    ),
)
def test_boundary_parser_rejects_zero_cryptographic_identity_hashes(path: tuple[str, str]) -> None:
    record = _boundary_record()
    section = record[path[0]]
    assert isinstance(section, dict)
    section[path[1]] = "0" * 64
    with pytest.raises(Nano3FixtureAttestationError, match="nonzero"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


def test_boundary_parser_rejects_zero_fixture_key_digest() -> None:
    record = _boundary_record()
    zero_key_id = "ed25519-sha256:" + "0" * 64
    record["fixture"]["fixture_key_id"] = zero_key_id  # type: ignore[index]
    record["signer"]["fixture_key_id"] = zero_key_id  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="nonzero"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


@pytest.mark.parametrize(
    ("field", "value", "message"),
    (
        ("outcome", "reserved", "outcome"),
        ("durable_commit", False, "durable_commit"),
    ),
)
def test_boundary_requires_durable_global_consumption_outcome(
    field: str, value: object, message: str
) -> None:
    record = _boundary_record()
    record["global_consumption"][field] = value  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match=message):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


@pytest.mark.parametrize("section", ("recovery", "global_consumption"))
def test_boundary_rejects_same_digest_for_distinct_request_receipt_roles(
    section: str,
) -> None:
    record = _boundary_record()
    if section == "recovery":
        record["recovery"]["recovery_medium_receipt_sha256"] = "9" * 64  # type: ignore[index]
    else:
        record["global_consumption"]["receipt_sha256"] = "b" * 64  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="digests must differ"):
        parse_nano3_fixture_boundary_attestation(_boundary_bytes(record))


def test_boundary_rejects_invalid_detached_signature() -> None:
    payload = _boundary_bytes()
    signature = bytearray(_sign(payload))
    signature[0] ^= 1
    with pytest.raises(Nano3FixtureAttestationError, match="signature is invalid"):
        verify_nano3_fixture_boundary_attestation(
            record_bytes=payload,
            signature=bytes(signature),
            fixture_public_key=_FIXTURE_PUBLIC_KEY,
            expected_bindings=_expected_boundary(),
            verification_time_utc=_ISSUED_AT + 10,
        )


def test_boundary_verifier_rejects_oversized_signed_record_before_crypto() -> None:
    with pytest.raises(Nano3FixtureAttestationError, match="size"):
        verify_nano3_fixture_boundary_attestation(
            record_bytes=b"x" * (128 * 1024 + 1),
            signature=b"x" * 64,
            fixture_public_key=_FIXTURE_PUBLIC_KEY,
            expected_bindings=_expected_boundary(),
            verification_time_utc=_ISSUED_AT + 10,
        )


def test_boundary_rejects_public_key_not_matching_expected_key_id() -> None:
    expected = _expected_boundary()
    expected = replace(
        expected,
        fixture=replace(expected.fixture, fixture_key_id="ed25519-sha256:" + "9" * 64),
    )
    payload = _boundary_bytes()
    with pytest.raises(Nano3FixtureAttestationError, match="does not match"):
        verify_nano3_fixture_boundary_attestation(
            record_bytes=payload,
            signature=_sign(payload),
            fixture_public_key=_FIXTURE_PUBLIC_KEY,
            expected_bindings=expected,
            verification_time_utc=_ISSUED_AT + 10,
        )


@pytest.mark.parametrize(
    ("binding", "value"),
    (
        ("fixture", "fixture-avalon-002"),
        ("challenge", "a" * 64),
        ("counter", 43),
        ("manifest", "b" * 64),
        ("nonce", "c" * 64),
        ("recovery_capsule", "d" * 64),
        ("recovery_receipt", "e" * 64),
        ("consumption_request", "f" * 64),
        ("consumption_receipt", "1" * 64),
        ("authority_domain", "dcent-global-permit-consumption-v2"),
        ("authority_counter", 701),
        ("unit_digest", "d" * 64),
    ),
)
def test_boundary_rejects_each_independent_binding_mismatch(binding: str, value: object) -> None:
    expected = _expected_boundary()
    if binding == "fixture":
        expected = replace(expected, fixture=replace(expected.fixture, asset_id=value))
    elif binding == "challenge":
        expected = replace(expected, session=replace(expected.session, host_challenge=value))
    elif binding == "counter":
        expected = replace(
            expected,
            session=replace(expected.session, session_counter=value),
            minimum_session_counter_exclusive=41,
        )
    elif binding == "manifest":
        expected = replace(expected, release=replace(expected.release, manifest_sha256=value))
    elif binding == "nonce":
        expected = replace(expected, permit=replace(expected.permit, operation_nonce=value))
    elif binding == "recovery_capsule":
        expected = replace(
            expected,
            recovery=replace(expected.recovery, recovery_capsule_sha256=value),
        )
    elif binding == "recovery_receipt":
        expected = replace(
            expected,
            recovery=replace(expected.recovery, recovery_medium_receipt_sha256=value),
        )
    elif binding == "consumption_request":
        expected = replace(
            expected,
            global_consumption=replace(expected.global_consumption, request_sha256=value),
        )
    elif binding == "consumption_receipt":
        expected = replace(
            expected,
            global_consumption=replace(expected.global_consumption, receipt_sha256=value),
        )
    elif binding == "authority_domain":
        expected = replace(
            expected,
            global_consumption=replace(expected.global_consumption, authority_domain=value),
        )
    elif binding == "authority_counter":
        expected = replace(
            expected,
            global_consumption=replace(expected.global_consumption, authority_counter=value),
        )
    else:
        expected = replace(expected, unit=replace(expected.unit, device_identity_digest=value))
    with pytest.raises(Nano3FixtureAttestationError, match="mismatch"):
        _verify_boundary(expected=expected)


def test_boundary_rejects_counter_that_does_not_advance_trusted_prior() -> None:
    expected = replace(_expected_boundary(), minimum_session_counter_exclusive=42)
    with pytest.raises(Nano3FixtureAttestationError, match="does not advance"):
        _verify_boundary(expected=expected)


def test_boundary_rejects_global_counter_that_does_not_advance_prior() -> None:
    expected = replace(_expected_boundary(), minimum_global_authority_counter_exclusive=700)
    with pytest.raises(Nano3FixtureAttestationError, match="global authority counter"):
        _verify_boundary(expected=expected)


@pytest.mark.parametrize("verification_time", (_ISSUED_AT - 1, _ISSUED_AT + 30))
def test_boundary_rejects_outside_fresh_ttl(verification_time: int) -> None:
    with pytest.raises(Nano3FixtureAttestationError, match="not valid"):
        _verify_boundary(verification_time_utc=verification_time)


def test_receipt_real_signature_sources_and_non_authorizing_result() -> None:
    verification = _verify_receipt()

    assert verification.verification_time_utc == _RECEIPT_VERIFIED_AT
    assert verification.session_counter_persistence_proven is False
    assert verification.global_consumption_authority_signature_verified is False
    assert verification.global_authority_counter_persistence_proven is False
    assert verification.run_receipt_counter_persistence_proven is False
    assert verification.measurement_origin_label == "fixture-signed-claim-labels"
    assert verification.measurement_provenance_verified is False
    assert verification.trusted_time_proven is False
    assert verification.exact_unit_cryptographically_proven is False
    assert verification.physical_measurements_proven is False
    assert verification.authorizes_device_contact is False
    assert verification.authorizes_erase is False
    assert verification.device_contact == "none"
    assert set(verification.evidence_sha256_by_type) == set(NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS)


def test_receipt_parser_rejects_noncanonical_json() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    payload = canonical_nano3_fixture_run_receipt_bytes(record) + b"\n"
    with pytest.raises(Nano3FixtureAttestationError, match="not canonical"):
        parse_nano3_fixture_run_receipt(payload)


def test_receipt_rejects_invalid_detached_signature() -> None:
    boundary, record = _verified_boundary_and_receipt()
    payload = canonical_nano3_fixture_run_receipt_bytes(record)
    signature = bytearray(_sign(payload))
    signature[-1] ^= 1
    with pytest.raises(Nano3FixtureAttestationError, match="signature is invalid"):
        verify_nano3_fixture_run_receipt(
            record_bytes=payload,
            signature=bytes(signature),
            fixture_public_key=_FIXTURE_PUBLIC_KEY,
            **_boundary_reverification_kwargs(),
            expected_bindings=_expected_run(boundary_sha256=boundary.attestation_sha256),
        )


def test_run_verifier_has_no_forgeable_boundary_dataclass_input() -> None:
    signature = inspect.signature(verify_nano3_fixture_run_receipt)
    assert "boundary_verification" not in signature.parameters
    assert {
        "boundary_record_bytes",
        "boundary_signature",
        "boundary_expected_bindings",
        "boundary_verification_time_utc",
    } <= set(signature.parameters)

    boundary, record = _verified_boundary_and_receipt()
    forged = replace(boundary, attestation_sha256="f" * 64)
    payload = canonical_nano3_fixture_run_receipt_bytes(record)
    kwargs = {
        "record_bytes": payload,
        "signature": _sign(payload),
        "fixture_public_key": _FIXTURE_PUBLIC_KEY,
        **_boundary_reverification_kwargs(),
        "expected_bindings": _expected_run(boundary_sha256=boundary.attestation_sha256),
        "boundary_verification": forged,
    }
    with pytest.raises(TypeError, match="boundary_verification"):
        verify_nano3_fixture_run_receipt(**kwargs)


def test_verification_results_expose_no_forgeable_positive_claims() -> None:
    boundary_positive_claims = {
        "signature_verified",
        "exact_bindings_verified",
        "freshness_verified",
        "session_counter_binding_verified",
        "global_consumption_binding_verified",
        "global_authority_counter_binding_verified",
    }
    receipt_positive_claims = {
        "signature_verified",
        "boundary_binding_verified",
        "exact_bindings_verified",
        "acquisition_source_labels_verified",
        "session_counter_binding_verified",
        "global_consumption_binding_verified",
        "global_authority_counter_binding_verified",
        "run_receipt_counter_binding_verified",
    }
    assert boundary_positive_claims.isdisjoint(
        inspect.signature(Nano3FixtureBoundaryVerification).parameters
    )
    assert receipt_positive_claims.isdisjoint(
        inspect.signature(Nano3FixtureRunReceiptVerification).parameters
    )

    directly_constructed_boundary = Nano3FixtureBoundaryVerification(
        attestation=None,  # type: ignore[arg-type]
        attestation_sha256="not-a-digest",
        fixture_public_key_sha256="not-a-key",
        verification_time_utc=-1,
    )
    directly_constructed_receipt = Nano3FixtureRunReceiptVerification(
        receipt=None,  # type: ignore[arg-type]
        receipt_sha256="not-a-digest",
        fixture_public_key_sha256="not-a-key",
        evidence_sha256_by_type={},
        verification_time_utc=-1,
    )
    assert boundary_positive_claims.isdisjoint(vars(directly_constructed_boundary))
    assert receipt_positive_claims.isdisjoint(vars(directly_constructed_receipt))
    assert directly_constructed_boundary.authorizes_erase is False
    assert directly_constructed_receipt.authorizes_erase is False

    with pytest.raises(TypeError, match="signature_verified"):
        Nano3FixtureBoundaryVerification(
            attestation=None,  # type: ignore[arg-type]
            attestation_sha256="not-a-digest",
            fixture_public_key_sha256="not-a-key",
            verification_time_utc=-1,
            signature_verified=True,  # type: ignore[call-arg]
        )


def test_run_verifier_internally_rejects_tampered_boundary_signature() -> None:
    boundary, record = _verified_boundary_and_receipt()
    payload = canonical_nano3_fixture_run_receipt_bytes(record)
    boundary_payload = _boundary_bytes()
    boundary_signature = bytearray(_sign(boundary_payload))
    boundary_signature[0] ^= 1
    with pytest.raises(Nano3FixtureAttestationError, match="signature is invalid"):
        verify_nano3_fixture_run_receipt(
            record_bytes=payload,
            signature=_sign(payload),
            fixture_public_key=_FIXTURE_PUBLIC_KEY,
            boundary_record_bytes=boundary_payload,
            boundary_signature=bytes(boundary_signature),
            boundary_expected_bindings=_expected_boundary(),
            boundary_verification_time_utc=_ISSUED_AT + 10,
            verification_time_utc=_RECEIPT_VERIFIED_AT,
            expected_bindings=_expected_run(boundary_sha256=boundary.attestation_sha256),
        )


@pytest.mark.parametrize("boundary_verification_time", (_ISSUED_AT + 15, _ISSUED_AT + 16))
def test_receipt_requires_boundary_verification_strictly_before_first_erase(
    boundary_verification_time: int,
) -> None:
    with pytest.raises(Nano3FixtureAttestationError, match="strictly predate"):
        _verify_receipt(boundary_verification_time_utc=boundary_verification_time)


def test_receipt_rejects_stale_and_future_live_verification() -> None:
    receipt_issued_at = _run_timing().receipt_issued_at_utc
    with pytest.raises(Nano3FixtureAttestationError, match="older than"):
        _verify_receipt(
            verification_time_utc=(receipt_issued_at + MAX_NANO3_FIXTURE_RECEIPT_LIVE_AGE_S + 1)
        )
    with pytest.raises(Nano3FixtureAttestationError, match="future-clock skew"):
        _verify_receipt(
            verification_time_utc=(receipt_issued_at - MAX_NANO3_FIXTURE_RECEIPT_FUTURE_SKEW_S - 1)
        )


def test_receipt_rejects_stale_total_run_duration() -> None:
    boundary, record = _verified_boundary_and_receipt()
    first_erase = _ISSUED_AT + 15
    run = Nano3FixtureRunTiming(
        boot_id=_BOOT_ID,
        first_erase_at_utc=first_erase,
        observation_started_at_utc=first_erase + 1,
        observation_ended_at_utc=first_erase + 86_399,
        receipt_issued_at_utc=first_erase + 86_401,
    )
    record["run"] = run.__dict__
    with pytest.raises(Nano3FixtureAttestationError, match="total first-erase"):
        _verify_receipt(
            record,
            expected=_expected_run(boundary_sha256=boundary.attestation_sha256, run=run),
        )


def test_receipt_rejects_independent_fixture_key_expectation_mismatch() -> None:
    expected = replace(_expected_run(), fixture_key_id="ed25519-sha256:" + "9" * 64)
    with pytest.raises(Nano3FixtureAttestationError, match="independent expectation"):
        _verify_receipt(expected=expected)


def test_receipt_rejects_independent_boundary_digest_mismatch() -> None:
    expected = replace(_expected_run(), boundary_attestation_sha256="9" * 64)
    with pytest.raises(Nano3FixtureAttestationError, match="digest differs"):
        _verify_receipt(expected=expected)


@pytest.mark.parametrize("evidence_type", sorted(NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS))
def test_receipt_rejects_wrong_source_for_each_evidence_type(
    evidence_type: str,
) -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    evidence = record["evidence"]
    assert isinstance(evidence, list)
    item = next(entry for entry in evidence if entry["evidence_type"] == evidence_type)
    item["acquisition_source_label"] = "fixture-device-proxy-x"
    payload = canonical_nano3_fixture_run_receipt_bytes(record)
    with pytest.raises(Nano3FixtureAttestationError, match="source label is not admitted"):
        parse_nano3_fixture_run_receipt(payload)


def test_receipt_rejects_replayed_evidence_id_across_source_labels() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    evidence = record["evidence"]
    assert isinstance(evidence, list)
    evidence[1]["evidence_id"] = evidence[0]["evidence_id"]
    with pytest.raises(Nano3FixtureAttestationError, match="repeats evidence ID"):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


def test_receipt_rejects_source_label_replay_across_evidence_types() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    evidence = record["evidence"]
    assert isinstance(evidence, list)
    first_label = evidence[0]["acquisition_source_label"]
    evidence[1]["acquisition_source_label"] = first_label
    with pytest.raises(Nano3FixtureAttestationError, match="source label"):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


def test_receipt_rejects_zero_evidence_hash() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    evidence = record["evidence"]
    assert isinstance(evidence, list)
    evidence[0]["sha256"] = "0" * 64
    with pytest.raises(Nano3FixtureAttestationError, match="nonzero"):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


def test_receipt_rejects_zero_boundary_digest() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    record["boundary"]["attestation_sha256"] = "0" * 64  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="nonzero"):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


def test_receipt_rejects_missing_evidence_type() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    evidence = record["evidence"]
    assert isinstance(evidence, list)
    evidence.pop()
    with pytest.raises(Nano3FixtureAttestationError, match="exactly one"):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


def test_receipt_rejects_repeated_evidence_type() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    evidence = record["evidence"]
    assert isinstance(evidence, list)
    evidence[-1] = copy.deepcopy(evidence[0])
    evidence[-1]["evidence_id"] = "fixture-evidence-distinct"
    with pytest.raises(Nano3FixtureAttestationError, match="repeats evidence type"):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


def test_receipt_rejects_noncanonical_evidence_order() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    evidence = record["evidence"]
    assert isinstance(evidence, list)
    evidence[0], evidence[1] = evidence[1], evidence[0]
    with pytest.raises(Nano3FixtureAttestationError, match="ordered"):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


@pytest.mark.parametrize(
    ("binding", "value"),
    (
        ("fixture", "fixture-avalon-002"),
        ("challenge", "a" * 64),
        ("counter", 43),
        ("manifest", "b" * 64),
        ("nonce", "c" * 64),
        ("recovery_capsule", "d" * 64),
        ("recovery_receipt", "e" * 64),
        ("consumption_request", "f" * 64),
        ("consumption_receipt", "1" * 64),
        ("authority_domain", "dcent-global-permit-consumption-v2"),
        ("authority_counter", 701),
        ("unit_digest", "d" * 64),
        ("boundary_sha", "e" * 64),
    ),
)
def test_receipt_rejects_cross_boundary_binding_substitution(binding: str, value: object) -> None:
    boundary, record = _verified_boundary_and_receipt()
    if binding == "fixture":
        record["fixture"]["asset_id"] = value  # type: ignore[index]
    elif binding == "challenge":
        record["session"]["host_challenge"] = value  # type: ignore[index]
    elif binding == "counter":
        record["session"]["session_counter"] = value  # type: ignore[index]
    elif binding == "manifest":
        record["release"]["manifest_sha256"] = value  # type: ignore[index]
    elif binding == "nonce":
        record["permit"]["operation_nonce"] = value  # type: ignore[index]
    elif binding == "recovery_capsule":
        record["recovery"]["recovery_capsule_sha256"] = value  # type: ignore[index]
    elif binding == "recovery_receipt":
        record["recovery"]["recovery_medium_receipt_sha256"] = value  # type: ignore[index]
    elif binding == "consumption_request":
        record["global_consumption"]["request_sha256"] = value  # type: ignore[index]
    elif binding == "consumption_receipt":
        record["global_consumption"]["receipt_sha256"] = value  # type: ignore[index]
    elif binding == "authority_domain":
        record["global_consumption"]["authority_domain"] = value  # type: ignore[index]
    elif binding == "authority_counter":
        record["global_consumption"]["authority_counter"] = value  # type: ignore[index]
    elif binding == "unit_digest":
        record["unit"]["device_identity_digest"] = value  # type: ignore[index]
    else:
        record["boundary"]["attestation_sha256"] = value  # type: ignore[index]
    payload = canonical_nano3_fixture_run_receipt_bytes(record)
    with pytest.raises(Nano3FixtureAttestationError, match="differs|exact verified"):
        verify_nano3_fixture_run_receipt(
            record_bytes=payload,
            signature=_sign(payload),
            fixture_public_key=_FIXTURE_PUBLIC_KEY,
            **_boundary_reverification_kwargs(),
            expected_bindings=_expected_run(boundary_sha256=boundary.attestation_sha256),
        )


@pytest.mark.parametrize("section", ("recovery", "global_consumption"))
def test_receipt_rejects_request_receipt_or_recovery_hash_swap(section: str) -> None:
    boundary, record = _verified_boundary_and_receipt()
    if section == "recovery":
        recovery = record["recovery"]
        assert isinstance(recovery, dict)
        recovery["recovery_capsule_sha256"], recovery["recovery_medium_receipt_sha256"] = (
            recovery["recovery_medium_receipt_sha256"],
            recovery["recovery_capsule_sha256"],
        )
    else:
        consumption = record["global_consumption"]
        assert isinstance(consumption, dict)
        consumption["request_sha256"], consumption["receipt_sha256"] = (
            consumption["receipt_sha256"],
            consumption["request_sha256"],
        )
    with pytest.raises(Nano3FixtureAttestationError, match="recovery|global-consumption"):
        _verify_receipt(
            record,
            expected=_expected_run(boundary_sha256=boundary.attestation_sha256),
        )


def test_receipt_rejects_same_session_id_with_conflicting_session_counter() -> None:
    boundary, record = _verified_boundary_and_receipt()
    record["session"]["session_counter"] = 43  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="session/counter"):
        _verify_receipt(
            record,
            expected=_expected_run(boundary_sha256=boundary.attestation_sha256),
        )


def test_receipt_rejects_first_erase_outside_boundary_ttl() -> None:
    boundary, record = _verified_boundary_and_receipt()
    run = replace(_run_timing(), first_erase_at_utc=_ISSUED_AT + 30)
    record["run"] = run.__dict__
    payload = canonical_nano3_fixture_run_receipt_bytes(record)
    with pytest.raises(Nano3FixtureAttestationError, match="outside"):
        verify_nano3_fixture_run_receipt(
            record_bytes=payload,
            signature=_sign(payload),
            fixture_public_key=_FIXTURE_PUBLIC_KEY,
            **_boundary_reverification_kwargs(),
            expected_bindings=_expected_run(boundary_sha256=boundary.attestation_sha256, run=run),
        )


def test_receipt_rejects_run_counter_that_does_not_advance_prior() -> None:
    expected = _expected_run(minimum_run_receipt_counter_exclusive=900)
    with pytest.raises(Nano3FixtureAttestationError, match="does not advance"):
        _verify_receipt(expected=expected)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    (
        ("outcome", "failed", "outcome"),
        ("durable_log_committed", False, "durable_log_committed"),
    ),
)
def test_receipt_requires_completed_durable_run_log(
    field: str, value: object, message: str
) -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    record["run_log"][field] = value  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match=message):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


def test_receipt_rejects_conflicting_run_receipt_counter() -> None:
    boundary, record = _verified_boundary_and_receipt()
    record["run_log"]["receipt_counter"] = 901  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="run-log counter"):
        _verify_receipt(
            record,
            expected=_expected_run(boundary_sha256=boundary.attestation_sha256),
        )


def test_receipt_rejects_nonmonotonic_timeline() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    record["run"]["observation_ended_at_utc"] = _ISSUED_AT + 59  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="not monotonic"):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


def test_receipt_rejects_late_issue() -> None:
    boundary, record = _verified_boundary_and_receipt()
    del boundary
    record["run"]["receipt_issued_at_utc"] = _ISSUED_AT + 241  # type: ignore[index]
    with pytest.raises(Nano3FixtureAttestationError, match="promptly"):
        parse_nano3_fixture_run_receipt(canonical_nano3_fixture_run_receipt_bytes(record))


def test_receipt_rejects_independent_evidence_hash_mismatch() -> None:
    expected_evidence = list(_evidence_bindings())
    expected_evidence[0] = replace(expected_evidence[0], sha256="f" * 64)
    expected = _expected_run(evidence=tuple(expected_evidence))
    with pytest.raises(Nano3FixtureAttestationError, match="evidence"):
        _verify_receipt(expected=expected)


def test_receipt_rejects_independent_run_mismatch() -> None:
    expected = _expected_run(
        run=replace(_run_timing(), boot_id="50000000-0000-4000-8000-000000000005")
    )
    with pytest.raises(Nano3FixtureAttestationError, match="timeline mismatch"):
        _verify_receipt(expected=expected)
