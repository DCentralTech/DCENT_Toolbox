# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import copy
import hashlib
import inspect

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core.nano3_fixture_authority import (
    NANO3_FIXTURE_AUTHORITY_MODE,
    NANO3_GLOBAL_CONSUMPTION_OUTCOME,
    NANO3_GLOBAL_CONSUMPTION_RECEIPT_SCHEMA,
    NANO3_GLOBAL_CONSUMPTION_REQUEST_SCHEMA,
    NANO3_GLOBAL_CONSUMPTION_SCOPE,
    NANO3_NAND_FINGERPRINT_CONTRACT,
    NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD,
    Nano3ConsumptionAssets,
    Nano3ConsumptionAuthority,
    Nano3ConsumptionRecovery,
    Nano3ConsumptionRelease,
    Nano3ConsumptionSession,
    Nano3ConsumptionTarget,
    Nano3ConsumptionValidity,
    Nano3FixtureAuthorityError,
    Nano3GlobalConsumptionExpectedBindings,
    Nano3GlobalConsumptionReceiptVerification,
    Nano3GlobalConsumptionRequestVerification,
    Nano3NandFingerprint,
    canonical_nano3_global_consumption_receipt_bytes,
    canonical_nano3_global_consumption_request_bytes,
    compute_nano3_nand_fingerprint_sha256,
    parse_nano3_global_consumption_receipt,
    parse_nano3_global_consumption_request,
    verify_nano3_global_consumption_receipt,
    verify_nano3_global_consumption_request,
)


_PRIVATE = Ed25519PrivateKey.from_private_bytes(
    bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
)
_PUBLIC = _PRIVATE.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
_KEY_ID = "ed25519-sha256:" + hashlib.sha256(_PUBLIC).hexdigest()
_NOW = 2_000_000_000
_REQUEST_ID = "30000000-0000-4000-8000-000000000003"
_SESSION_ID = "40000000-0000-4000-8000-000000000004"
_RECEIPT_ID = "50000000-0000-4000-8000-000000000005"
_HASHES = {
    name: hashlib.sha256(name.encode("ascii")).hexdigest()
    for name in (
        "nonce",
        "challenge",
        "permit",
        "manifest",
        "image",
        "qualification",
        "capsule",
        "medium-receipt",
        "loader",
        "manufacturer-identity-evidence",
        "nand-probe-evidence",
    )
}


def _nand_preimage() -> dict[str, object]:
    return {
        "contract": NANO3_NAND_FINGERPRINT_CONTRACT,
        "manufacturer": "winbond",
        "manufacturer_id_hex": "ef",
        "device_id_hex": "aa21",
        "capacity_bytes": 134_217_728,
        "page_size_bytes": 2_048,
        "erase_block_size_bytes": 131_072,
        "probe_evidence_sha256": _HASHES["nand-probe-evidence"],
    }


def _nand_record() -> dict[str, object]:
    preimage = _nand_preimage()
    return {
        **preimage,
        "fingerprint_sha256": compute_nano3_nand_fingerprint_sha256(preimage),
    }


def _request() -> dict[str, object]:
    return {
        "schema": NANO3_GLOBAL_CONSUMPTION_REQUEST_SCHEMA,
        "request_id": _REQUEST_ID,
        "operation_nonce": _HASHES["nonce"],
        "authorization_scope": NANO3_GLOBAL_CONSUMPTION_SCOPE,
        "session": {
            "session_id": _SESSION_ID,
            "host_challenge": _HASHES["challenge"],
        },
        "permit_sha256": _HASHES["permit"],
        "release": {
            "manifest_sha256": _HASHES["manifest"],
            "image_sha256": _HASHES["image"],
            "qualification_record_sha256": _HASHES["qualification"],
        },
        "recovery": {
            "capsule_sha256": _HASHES["capsule"],
            "medium_receipt_sha256": _HASHES["medium-receipt"],
            "loader_sha256": _HASHES["loader"],
        },
        "target": {
            "manufacturer": "canaan",
            "manufacturer_identity_method": NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD,
            "model": "nano3",
            "model_profile_revision": "nano3-profile-v5",
            "hardware_revision": "nano3-rev-a",
            "unit_asset_id": "nano3-unit-0001",
            "manufacturer_identity_evidence_sha256": _HASHES["manufacturer-identity-evidence"],
            "nand_fingerprint": _nand_record(),
        },
        "assets": {
            "fixture_asset_id": "fixture-0001",
            "charger_asset_id": "charger-0001",
            "cable_asset_id": "cable-0001",
        },
        "authority": {
            "mode": NANO3_FIXTURE_AUTHORITY_MODE,
            "authority_key_id": _KEY_ID,
            "counter_domain": "fixture-0001-global-consumption",
        },
        "validity": {
            "issued_at_utc": _NOW,
            "expires_at_utc": _NOW + 90,
        },
    }


def _expected() -> Nano3GlobalConsumptionExpectedBindings:
    preimage = _nand_preimage()
    nand = Nano3NandFingerprint(
        contract=NANO3_NAND_FINGERPRINT_CONTRACT,
        manufacturer="winbond",
        manufacturer_id_hex="ef",
        device_id_hex="aa21",
        capacity_bytes=134_217_728,
        page_size_bytes=2_048,
        erase_block_size_bytes=131_072,
        probe_evidence_sha256=_HASHES["nand-probe-evidence"],
        fingerprint_sha256=compute_nano3_nand_fingerprint_sha256(preimage),
    )
    return Nano3GlobalConsumptionExpectedBindings(
        request_id=_REQUEST_ID,
        operation_nonce=_HASHES["nonce"],
        authorization_scope=NANO3_GLOBAL_CONSUMPTION_SCOPE,
        session=Nano3ConsumptionSession(
            session_id=_SESSION_ID,
            host_challenge=_HASHES["challenge"],
        ),
        permit_sha256=_HASHES["permit"],
        release=Nano3ConsumptionRelease(
            manifest_sha256=_HASHES["manifest"],
            image_sha256=_HASHES["image"],
            qualification_record_sha256=_HASHES["qualification"],
        ),
        recovery=Nano3ConsumptionRecovery(
            capsule_sha256=_HASHES["capsule"],
            medium_receipt_sha256=_HASHES["medium-receipt"],
            loader_sha256=_HASHES["loader"],
        ),
        target=Nano3ConsumptionTarget(
            manufacturer="canaan",
            manufacturer_identity_method=NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD,
            model="nano3",
            model_profile_revision="nano3-profile-v5",
            hardware_revision="nano3-rev-a",
            unit_asset_id="nano3-unit-0001",
            manufacturer_identity_evidence_sha256=_HASHES["manufacturer-identity-evidence"],
            nand_fingerprint=nand,
        ),
        assets=Nano3ConsumptionAssets(
            fixture_asset_id="fixture-0001",
            charger_asset_id="charger-0001",
            cable_asset_id="cable-0001",
        ),
        authority=Nano3ConsumptionAuthority(
            mode=NANO3_FIXTURE_AUTHORITY_MODE,
            authority_key_id=_KEY_ID,
            counter_domain="fixture-0001-global-consumption",
        ),
        validity=Nano3ConsumptionValidity(
            issued_at_utc=_NOW,
            expires_at_utc=_NOW + 90,
        ),
    )


def _receipt(
    request: dict[str, object], request_sha256: str, *, counter: int = 101
) -> dict[str, object]:
    return {
        "schema": NANO3_GLOBAL_CONSUMPTION_RECEIPT_SCHEMA,
        "receipt_id": _RECEIPT_ID,
        "request_sha256": request_sha256,
        "operation_nonce": request["operation_nonce"],
        "authorization_scope": request["authorization_scope"],
        "session": copy.deepcopy(request["session"]),
        "permit_sha256": request["permit_sha256"],
        "release": copy.deepcopy(request["release"]),
        "recovery": copy.deepcopy(request["recovery"]),
        "target": copy.deepcopy(request["target"]),
        "assets": copy.deepcopy(request["assets"]),
        "authority": {
            "mode": NANO3_FIXTURE_AUTHORITY_MODE,
            "authority_key_id": _KEY_ID,
            "counter_domain": "fixture-0001-global-consumption",
            "fixture_counter": counter,
        },
        "outcome": NANO3_GLOBAL_CONSUMPTION_OUTCOME,
        "durable_commits": {
            "nonce_rollback_protected": True,
            "fixture_secure_log_committed": True,
            "recovery_medium_receipt_committed": True,
            "interlock_session_latched": True,
        },
        "issued_at_utc": _NOW + 10,
        "approval": {
            "algorithm": "ed25519",
            "fixture_key_id": _KEY_ID,
            "detached": True,
        },
    }


def _signed_pair(
    request: dict[str, object] | None = None, *, counter: int = 101
) -> tuple[bytes, bytes, bytes]:
    selected = _request() if request is None else request
    request_bytes = canonical_nano3_global_consumption_request_bytes(selected)
    receipt = _receipt(selected, hashlib.sha256(request_bytes).hexdigest(), counter=counter)
    receipt_bytes = canonical_nano3_global_consumption_receipt_bytes(receipt)
    return request_bytes, receipt_bytes, _PRIVATE.sign(receipt_bytes)


def _verify_pair(
    *,
    request: dict[str, object] | None = None,
    expected: Nano3GlobalConsumptionExpectedBindings | None = None,
    counter: int = 101,
    previous_counter: int = 100,
    verification_time: int = _NOW + 20,
):
    request_bytes, receipt_bytes, signature = _signed_pair(request, counter=counter)
    return verify_nano3_global_consumption_receipt(
        request_bytes=request_bytes,
        receipt_bytes=receipt_bytes,
        signature=signature,
        fixture_public_key=_PUBLIC,
        expected_request_bindings=_expected() if expected is None else expected,
        trusted_previous_fixture_counter=previous_counter,
        verification_time_utc=verification_time,
    )


def test_request_exact_identity_fingerprint_and_freshness_are_non_authorizing() -> None:
    payload = canonical_nano3_global_consumption_request_bytes(_request())
    result = verify_nano3_global_consumption_request(
        record_bytes=payload,
        expected_bindings=_expected(),
        verification_time_utc=_NOW + 5,
    )
    assert result.request.target.manufacturer == "canaan"
    assert result.request.target.nand_fingerprint.contract.endswith(".v1")
    assert not hasattr(result, "exact_bindings_verified")
    assert not hasattr(result, "freshness_window_matched")
    assert result.trusted_time_proven is False
    assert result.physical_target_identity_proven is False
    assert result.global_uniqueness_proven is False
    assert result.authorizes_device_contact is False
    assert result.authorizes_mutation is False


def test_verification_result_fixed_claims_are_not_constructor_inputs() -> None:
    request_parameters = set(
        inspect.signature(Nano3GlobalConsumptionRequestVerification).parameters
    )
    assert {
        "exact_bindings_verified",
        "freshness_window_matched",
        "trusted_time_proven",
        "global_uniqueness_proven",
        "physical_target_identity_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
        "device_contact",
    }.isdisjoint(request_parameters)

    receipt_parameters = set(
        inspect.signature(Nano3GlobalConsumptionReceiptVerification).parameters
    )
    assert {
        "signature_verified",
        "durable_commit_claims_verified",
        "exact_request_bindings_verified",
        "freshness_window_matched",
        "counter_step_matched",
        "trusted_time_proven",
        "counter_persistence_proven",
        "global_uniqueness_proven",
        "physical_target_identity_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
        "device_contact",
    }.isdisjoint(receipt_parameters)


def test_nand_fingerprint_digest_is_recomputed_from_closed_contract() -> None:
    record = _request()
    target = record["target"]
    assert isinstance(target, dict)
    nand = target["nand_fingerprint"]
    assert isinstance(nand, dict)
    nand["capacity_bytes"] = 268_435_456
    with pytest.raises(Nano3FixtureAuthorityError, match="does not match"):
        parse_nano3_global_consumption_request(
            canonical_nano3_global_consumption_request_bytes(record)
        )


@pytest.mark.parametrize(
    ("path", "replacement"),
    (
        (("session", "host_challenge"), hashlib.sha256(b"other").hexdigest()),
        (("target", "manufacturer"), "not-canaan"),
        (("target", "manufacturer_identity_method"), "legacy-method-v0"),
        (
            ("target", "manufacturer_identity_evidence_sha256"),
            hashlib.sha256(b"other-evidence").hexdigest(),
        ),
        (("assets", "cable_asset_id"), "cable-0002"),
    ),
)
def test_request_rejects_every_independent_expected_binding_mismatch(
    path: tuple[str, ...], replacement: object
) -> None:
    record = _request()
    cursor: dict[str, object] = record
    for key in path[:-1]:
        cursor = cursor[key]  # type: ignore[assignment]
    cursor[path[-1]] = replacement
    payload = canonical_nano3_global_consumption_request_bytes(record)
    with pytest.raises(
        Nano3FixtureAuthorityError,
        match="exact binding mismatch|exactly 'canaan'|method is unsupported",
    ):
        verify_nano3_global_consumption_request(
            record_bytes=payload,
            expected_bindings=_expected(),
            verification_time_utc=_NOW + 5,
        )


@pytest.mark.parametrize("verification_time", (_NOW - 1, _NOW + 90))
def test_request_rejects_stale_time(verification_time: int) -> None:
    with pytest.raises(Nano3FixtureAuthorityError, match="not fresh"):
        verify_nano3_global_consumption_request(
            record_bytes=canonical_nano3_global_consumption_request_bytes(_request()),
            expected_bindings=_expected(),
            verification_time_utc=verification_time,
        )


def test_request_rejects_long_ttl_unknown_duplicate_bool_and_zero_hash() -> None:
    record = _request()
    validity = record["validity"]
    assert isinstance(validity, dict)
    validity["expires_at_utc"] = _NOW + 121
    with pytest.raises(Nano3FixtureAuthorityError, match="TTL"):
        parse_nano3_global_consumption_request(
            canonical_nano3_global_consumption_request_bytes(record)
        )
    record = _request()
    record["unknown"] = True
    with pytest.raises(Nano3FixtureAuthorityError, match="unknown"):
        parse_nano3_global_consumption_request(
            canonical_nano3_global_consumption_request_bytes(record)
        )
    record = _request()
    record["operation_nonce"] = "0" * 64
    with pytest.raises(Nano3FixtureAuthorityError, match="nonzero"):
        parse_nano3_global_consumption_request(
            canonical_nano3_global_consumption_request_bytes(record)
        )
    record = _request()
    validity = record["validity"]
    assert isinstance(validity, dict)
    validity["issued_at_utc"] = True
    with pytest.raises(Nano3FixtureAuthorityError, match="integer"):
        parse_nano3_global_consumption_request(
            canonical_nano3_global_consumption_request_bytes(record)
        )
    duplicate = (
        b'{"schema":"dcent.nano3.global-consumption-request.v1",'
        b'"schema":"dcent.nano3.global-consumption-request.v1"}\n'
    )
    with pytest.raises(Nano3FixtureAuthorityError, match="repeats JSON key"):
        parse_nano3_global_consumption_request(duplicate)


def test_signed_receipt_is_exact_fresh_non_authorizing_claim() -> None:
    result = _verify_pair()
    assert not hasattr(result, "signature_verified")
    assert not hasattr(result, "durable_commit_claims_verified")
    assert not hasattr(result, "exact_request_bindings_verified")
    assert not hasattr(result, "counter_step_matched")
    assert not hasattr(result, "freshness_window_matched")
    assert result.receipt.outcome == NANO3_GLOBAL_CONSUMPTION_OUTCOME
    assert result.trusted_time_proven is False
    assert result.counter_persistence_proven is False
    assert result.global_uniqueness_proven is False
    assert result.physical_target_identity_proven is False
    assert result.authorizes_device_contact is False
    assert result.authorizes_mutation is False


def test_receipt_reverifies_request_against_independent_expected_bindings() -> None:
    attacker_request = _request()
    attacker_request["permit_sha256"] = hashlib.sha256(b"attacker-permit").hexdigest()
    with pytest.raises(Nano3FixtureAuthorityError, match="exact binding mismatch"):
        _verify_pair(request=attacker_request)


@pytest.mark.parametrize(
    ("path", "replacement", "message"),
    (
        (("request_sha256",), hashlib.sha256(b"wrong-request").hexdigest(), "request hash"),
        (
            ("session", "host_challenge"),
            hashlib.sha256(b"wrong-challenge").hexdigest(),
            "exact request binding",
        ),
        (("authorization_scope",), "nano3-unscoped", "scope is unsupported"),
    ),
)
def test_receipt_rejects_request_hash_session_and_scope_substitution(
    path: tuple[str, ...], replacement: object, message: str
) -> None:
    request = _request()
    request_bytes = canonical_nano3_global_consumption_request_bytes(request)
    receipt = _receipt(request, hashlib.sha256(request_bytes).hexdigest())
    cursor: dict[str, object] = receipt
    for key in path[:-1]:
        cursor = cursor[key]  # type: ignore[assignment]
    cursor[path[-1]] = replacement
    receipt_bytes = canonical_nano3_global_consumption_receipt_bytes(receipt)
    with pytest.raises(Nano3FixtureAuthorityError, match=message):
        verify_nano3_global_consumption_receipt(
            request_bytes=request_bytes,
            receipt_bytes=receipt_bytes,
            signature=_PRIVATE.sign(receipt_bytes),
            fixture_public_key=_PUBLIC,
            expected_request_bindings=_expected(),
            trusted_previous_fixture_counter=100,
            verification_time_utc=_NOW + 20,
        )


@pytest.mark.parametrize("previous", (99, 101))
def test_receipt_counter_must_equal_trusted_previous_plus_one(previous: int) -> None:
    with pytest.raises(Nano3FixtureAuthorityError, match="exactly one"):
        _verify_pair(previous_counter=previous)


def test_receipt_counter_has_no_default() -> None:
    parameter = inspect.signature(verify_nano3_global_consumption_receipt).parameters[
        "trusted_previous_fixture_counter"
    ]
    assert parameter.default is inspect.Parameter.empty


@pytest.mark.parametrize("verification_time", (_NOW - 1, _NOW + 90))
def test_receipt_rejects_expired_or_not_yet_valid_request(
    verification_time: int,
) -> None:
    with pytest.raises(Nano3FixtureAuthorityError, match="not fresh"):
        _verify_pair(verification_time=verification_time)


def test_receipt_rejects_issue_after_verification_and_scoped_outcome_change() -> None:
    request = _request()
    request_bytes = canonical_nano3_global_consumption_request_bytes(request)
    receipt = _receipt(request, hashlib.sha256(request_bytes).hexdigest())
    receipt["issued_at_utc"] = _NOW + 30
    receipt_bytes = canonical_nano3_global_consumption_receipt_bytes(receipt)
    with pytest.raises(Nano3FixtureAuthorityError, match="fresh request window"):
        verify_nano3_global_consumption_receipt(
            request_bytes=request_bytes,
            receipt_bytes=receipt_bytes,
            signature=_PRIVATE.sign(receipt_bytes),
            fixture_public_key=_PUBLIC,
            expected_request_bindings=_expected(),
            trusted_previous_fixture_counter=100,
            verification_time_utc=_NOW + 20,
        )
    receipt["issued_at_utc"] = _NOW + 10
    receipt["outcome"] = "consumed-no-refund"
    with pytest.raises(Nano3FixtureAuthorityError, match="protected Nano 3 scope"):
        parse_nano3_global_consumption_receipt(
            canonical_nano3_global_consumption_receipt_bytes(receipt)
        )


@pytest.mark.parametrize(
    "field",
    (
        "nonce_rollback_protected",
        "fixture_secure_log_committed",
        "recovery_medium_receipt_committed",
        "interlock_session_latched",
    ),
)
def test_receipt_requires_each_durable_commit(field: str) -> None:
    request = _request()
    request_bytes = canonical_nano3_global_consumption_request_bytes(request)
    receipt = _receipt(request, hashlib.sha256(request_bytes).hexdigest())
    commits = receipt["durable_commits"]
    assert isinstance(commits, dict)
    commits[field] = False
    with pytest.raises(Nano3FixtureAuthorityError, match="exactly true"):
        parse_nano3_global_consumption_receipt(
            canonical_nano3_global_consumption_receipt_bytes(receipt)
        )


def test_receipt_rejects_signature_and_key_pin_tamper() -> None:
    request_bytes, receipt_bytes, signature = _signed_pair()
    tampered = bytearray(signature)
    tampered[0] ^= 1
    with pytest.raises(Nano3FixtureAuthorityError, match="signature is invalid"):
        verify_nano3_global_consumption_receipt(
            request_bytes=request_bytes,
            receipt_bytes=receipt_bytes,
            signature=bytes(tampered),
            fixture_public_key=_PUBLIC,
            expected_request_bindings=_expected(),
            trusted_previous_fixture_counter=100,
            verification_time_utc=_NOW + 20,
        )
    wrong = copy.deepcopy(_expected())
    object.__setattr__(
        wrong.authority,
        "authority_key_id",
        "ed25519-sha256:" + hashlib.sha256(b"wrong").hexdigest(),
    )
    with pytest.raises(Nano3FixtureAuthorityError, match="public key does not match"):
        verify_nano3_global_consumption_receipt(
            request_bytes=request_bytes,
            receipt_bytes=receipt_bytes,
            signature=signature,
            fixture_public_key=_PUBLIC,
            expected_request_bindings=wrong,
            trusted_previous_fixture_counter=100,
            verification_time_utc=_NOW + 20,
        )
