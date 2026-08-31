# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import inspect

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core.nano3_recovery_medium import (
    NANO3_RECOVERY_CAPSULE_SCHEMA,
    NANO3_RECOVERY_MEDIUM_IMAGE_MIN_BYTES,
    NANO3_RECOVERY_MEDIUM_IDENTITY_METHOD,
    NANO3_RECOVERY_MEDIUM_INDEPENDENCE_CLASS,
    NANO3_RECOVERY_MEDIUM_RECEIPT_SCHEMA,
    NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD,
    Nano3RecoveryCapsuleExpectedBindings,
    Nano3RecoveryCapsuleVerification,
    Nano3RecoveryMediumError,
    Nano3RecoveryMediumReceiptVerification,
    Nano3RecoveryMediumReceiptExpectedBindings,
    Nano3RecoveryMediumSetVerification,
    canonical_nano3_recovery_capsule_bytes,
    canonical_nano3_recovery_medium_receipt_bytes,
    parse_nano3_recovery_capsule,
    parse_nano3_recovery_medium_receipt,
    verify_nano3_recovery_capsule,
    verify_nano3_recovery_medium_receipt,
    verify_nano3_recovery_medium_set,
)


_PRIVATE = Ed25519PrivateKey.from_private_bytes(
    bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
)
_PUBLIC = _PRIVATE.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
_KEY_ID = "ed25519-sha256:" + hashlib.sha256(_PUBLIC).hexdigest()
_NOW = 2_000_000_000
_SESSION_ID = "10000000-0000-4000-8000-000000000001"
_CHALLENGE = hashlib.sha256(b"host-recovery-challenge").hexdigest()
_READBACK_BYTES = 136_733_824
_READBACK_SHA256 = hashlib.sha256(b"full-medium-readback").hexdigest()
_HASHES = {
    name: hashlib.sha256(name.encode("ascii")).hexdigest()
    for name in (
        "manifest",
        "image",
        "qualification",
        "manufacturer-evidence",
        "rollback",
        "loader",
        "recovery-tool",
        "instructions",
    )
}
_SIZES = {
    "rollback": 134_217_728,
    "loader": 512_000,
    "recovery-tool": 2_000_000,
    "instructions": 4_096,
}


def _artifact(name: str, filename: str) -> dict[str, object]:
    return {
        "filename": filename,
        "sha256": _HASHES[name],
        "size_bytes": _SIZES[name],
    }


def _capsule() -> dict[str, object]:
    return {
        "schema": NANO3_RECOVERY_CAPSULE_SCHEMA,
        "capsule_id": "nano3-capsule-20260822-001",
        "release": {
            "manifest_sha256": _HASHES["manifest"],
            "image_sha256": _HASHES["image"],
            "qualification_record_sha256": _HASHES["qualification"],
            "release_generation": 9,
        },
        "target": {
            "manufacturer": "canaan",
            "manufacturer_identity_method": NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD,
            "model": "nano3",
            "model_profile_revision": "nano3-profile-v5",
            "hardware_revision": "nano3-rev-a",
            "unit_asset_id": "nano3-unit-0001",
            "manufacturer_identity_evidence_sha256": _HASHES["manufacturer-evidence"],
        },
        "artifacts": {
            "rollback": _artifact("rollback", "stock-nano3-rollback.kdimg"),
            "loader": _artifact("loader", "k230-loader.bin"),
            "recovery_tool": _artifact("recovery-tool", "dcent-recovery.exe"),
            "instructions": _artifact("instructions", "RECOVERY.txt"),
        },
        "recovery_policy": {
            "independence_class": NANO3_RECOVERY_MEDIUM_INDEPENDENCE_CLASS,
            "minimum_verified_copies": 2,
            "medium_image_size_bytes": _READBACK_BYTES,
            "medium_image_sha256": _READBACK_SHA256,
            "manual_brom_recovery_required": True,
            "automatic_rollback_proven": False,
        },
    }


def _capsule_bytes() -> bytes:
    return canonical_nano3_recovery_capsule_bytes(_capsule())


def _capsule_kwargs(record_bytes: bytes) -> dict[str, object]:
    return {
        "record_bytes": record_bytes,
        "expected_capsule_sha256": hashlib.sha256(record_bytes).hexdigest(),
        "expected_manifest_sha256": _HASHES["manifest"],
        "expected_image_sha256": _HASHES["image"],
        "expected_qualification_record_sha256": _HASHES["qualification"],
        "expected_release_generation": 9,
        "expected_model_profile_revision": "nano3-profile-v5",
        "expected_hardware_revision": "nano3-rev-a",
        "expected_unit_asset_id": "nano3-unit-0001",
        "expected_manufacturer_identity_evidence_sha256": _HASHES["manufacturer-evidence"],
        "expected_rollback_sha256": _HASHES["rollback"],
        "expected_rollback_size_bytes": _SIZES["rollback"],
        "expected_loader_sha256": _HASHES["loader"],
        "expected_loader_size_bytes": _SIZES["loader"],
        "expected_recovery_tool_sha256": _HASHES["recovery-tool"],
        "expected_recovery_tool_size_bytes": _SIZES["recovery-tool"],
        "expected_instructions_sha256": _HASHES["instructions"],
        "expected_instructions_size_bytes": _SIZES["instructions"],
        "expected_medium_image_size_bytes": _READBACK_BYTES,
        "expected_medium_image_sha256": _READBACK_SHA256,
    }


def _capsule_expected_bindings(record_bytes: bytes) -> Nano3RecoveryCapsuleExpectedBindings:
    kwargs = _capsule_kwargs(record_bytes)
    kwargs.pop("record_bytes")
    return Nano3RecoveryCapsuleExpectedBindings(
        **{key.removeprefix("expected_"): value for key, value in kwargs.items()}
    )


def _receipt(
    capsule_sha256: str,
    *,
    medium_asset_id: str = "recovery-medium-0001",
    identity_digest: str | None = None,
    fixture_counter: int = 42,
    receipt_id: str = "20000000-0000-4000-8000-000000000002",
    session_id: str = _SESSION_ID,
) -> dict[str, object]:
    identity_digest = identity_digest or hashlib.sha256(medium_asset_id.encode("ascii")).hexdigest()
    return {
        "schema": NANO3_RECOVERY_MEDIUM_RECEIPT_SCHEMA,
        "receipt_id": receipt_id,
        "capsule_sha256": capsule_sha256,
        "medium": {
            "asset_id": medium_asset_id,
            "manufacturer": "sandisk",
            "model": "ultra-fit-32gb",
            "hardware_identity_method": NANO3_RECOVERY_MEDIUM_IDENTITY_METHOD,
            "hardware_identity_digest": identity_digest,
            "independence_class": NANO3_RECOVERY_MEDIUM_INDEPENDENCE_CLASS,
        },
        "fixture": {
            "asset_id": "fixture-0001",
            "authority_key_id": _KEY_ID,
            "counter_domain": "fixture-0001-recovery-medium",
        },
        "session": {"session_id": session_id, "host_challenge": _CHALLENGE},
        "validity": {
            "issued_at_utc": _NOW,
            "expires_at_utc": _NOW + 120,
        },
        "verification": {
            "verified_at_utc": _NOW + 10,
            "fixture_counter": fixture_counter,
            "full_write_completed": True,
            "flush_completed": True,
            "full_readback_completed": True,
            "bytes_read_back": _READBACK_BYTES,
            "readback_sha256": _READBACK_SHA256,
        },
        "durable_commits": {
            "independent_from_flash_host": True,
            "receipt_committed_to_medium": True,
            "fixture_secure_log_committed": True,
            "medium_presence_latched": True,
        },
        "approval": {
            "algorithm": "ed25519",
            "fixture_key_id": _KEY_ID,
            "detached": True,
        },
    }


def _verify_receipt(
    receipt: dict[str, object],
    *,
    previous_counter: int,
    verification_time: int = _NOW + 20,
):
    payload = canonical_nano3_recovery_medium_receipt_bytes(receipt)
    return verify_nano3_recovery_medium_receipt(
        **_receipt_kwargs(
            receipt,
            payload,
            previous_counter=previous_counter,
            verification_time=verification_time,
        )
    )


def _receipt_kwargs(
    receipt: dict[str, object],
    payload: bytes,
    *,
    previous_counter: int,
    verification_time: int = _NOW + 20,
) -> dict[str, object]:
    medium = receipt["medium"]
    session = receipt["session"]
    assert isinstance(medium, dict) and isinstance(session, dict)
    return {
        "record_bytes": payload,
        "signature": _PRIVATE.sign(payload),
        "fixture_public_key": _PUBLIC,
        "expected_fixture_key_id": _KEY_ID,
        "expected_capsule_sha256": str(receipt["capsule_sha256"]),
        "expected_medium_asset_id": str(medium["asset_id"]),
        "expected_medium_manufacturer": "sandisk",
        "expected_medium_model": "ultra-fit-32gb",
        "expected_medium_hardware_identity_digest": str(medium["hardware_identity_digest"]),
        "expected_fixture_asset_id": "fixture-0001",
        "expected_counter_domain": "fixture-0001-recovery-medium",
        "expected_session_id": str(session["session_id"]),
        "expected_host_challenge": _CHALLENGE,
        "trusted_previous_fixture_counter": previous_counter,
        "verification_time_utc": verification_time,
        "expected_medium_image_size_bytes": _READBACK_BYTES,
        "expected_medium_image_sha256": _READBACK_SHA256,
    }


def _receipt_expected_bindings(
    receipt: dict[str, object],
) -> Nano3RecoveryMediumReceiptExpectedBindings:
    medium = receipt["medium"]
    session = receipt["session"]
    assert isinstance(medium, dict) and isinstance(session, dict)
    return Nano3RecoveryMediumReceiptExpectedBindings(
        medium_asset_id=str(medium["asset_id"]),
        medium_manufacturer=str(medium["manufacturer"]),
        medium_model=str(medium["model"]),
        medium_hardware_identity_digest=str(medium["hardware_identity_digest"]),
        session_id=str(session["session_id"]),
    )


def _set_kwargs(
    receipts: tuple[dict[str, object], ...],
    *,
    previous_counter: int = 41,
    capsule_bytes: bytes | None = None,
) -> dict[str, object]:
    capsule_bytes = capsule_bytes or _capsule_bytes()
    receipt_bytes = tuple(
        canonical_nano3_recovery_medium_receipt_bytes(receipt) for receipt in receipts
    )
    return {
        "capsule_record_bytes": capsule_bytes,
        "capsule_expected_bindings": _capsule_expected_bindings(capsule_bytes),
        "receipt_record_bytes": receipt_bytes,
        "receipt_signatures": tuple(_PRIVATE.sign(payload) for payload in receipt_bytes),
        "receipt_expected_bindings": tuple(
            _receipt_expected_bindings(receipt) for receipt in receipts
        ),
        "fixture_public_key": _PUBLIC,
        "expected_fixture_key_id": _KEY_ID,
        "expected_fixture_asset_id": "fixture-0001",
        "expected_counter_domain": "fixture-0001-recovery-medium",
        "expected_host_challenge": _CHALLENGE,
        "trusted_previous_fixture_counter": previous_counter,
        "verification_time_utc": _NOW + 20,
    }


def test_capsule_pins_digest_target_and_all_artifact_facts() -> None:
    payload = _capsule_bytes()
    result = verify_nano3_recovery_capsule(**_capsule_kwargs(payload))
    assert result.capsule_sha256 == hashlib.sha256(payload).hexdigest()
    assert result.capsule.target.manufacturer == "canaan"
    assert result.physical_target_identity_proven is False
    assert result.authorizes_device_contact is False
    assert result.authorizes_mutation is False


@pytest.mark.parametrize(
    "expected_field",
    (
        "expected_rollback_sha256",
        "expected_rollback_size_bytes",
        "expected_loader_sha256",
        "expected_loader_size_bytes",
        "expected_recovery_tool_sha256",
        "expected_recovery_tool_size_bytes",
        "expected_instructions_sha256",
        "expected_instructions_size_bytes",
    ),
)
def test_capsule_rejects_each_artifact_hash_or_size_mismatch(
    expected_field: str,
) -> None:
    payload = _capsule_bytes()
    kwargs = _capsule_kwargs(payload)
    kwargs[expected_field] = (
        hashlib.sha256(b"different").hexdigest()
        if expected_field.endswith("sha256")
        else int(kwargs[expected_field]) + 1
    )
    with pytest.raises(Nano3RecoveryMediumError, match="artifact hash/size"):
        verify_nano3_recovery_capsule(**kwargs)


def test_capsule_rejects_digest_target_and_duplicate_basename() -> None:
    payload = _capsule_bytes()
    kwargs = _capsule_kwargs(payload)
    kwargs["expected_capsule_sha256"] = hashlib.sha256(b"other").hexdigest()
    with pytest.raises(Nano3RecoveryMediumError, match="digest mismatch"):
        verify_nano3_recovery_capsule(**kwargs)

    record = _capsule()
    artifacts = record["artifacts"]
    assert isinstance(artifacts, dict)
    loader = artifacts["loader"]
    rollback = artifacts["rollback"]
    assert isinstance(loader, dict) and isinstance(rollback, dict)
    loader["filename"] = rollback["filename"]
    with pytest.raises(Nano3RecoveryMediumError, match="basenames must be unique"):
        parse_nano3_recovery_capsule(canonical_nano3_recovery_capsule_bytes(record))


def test_capsule_closed_schema_and_placeholders_fail() -> None:
    record = _capsule()
    record["extra"] = True
    with pytest.raises(Nano3RecoveryMediumError, match="unknown"):
        parse_nano3_recovery_capsule(canonical_nano3_recovery_capsule_bytes(record))
    record = _capsule()
    release = record["release"]
    assert isinstance(release, dict)
    release["manifest_sha256"] = "0" * 64
    with pytest.raises(Nano3RecoveryMediumError, match="nonzero"):
        parse_nano3_recovery_capsule(canonical_nano3_recovery_capsule_bytes(record))
    duplicate = (
        b'{"schema":"dcent.nano3.recovery-capsule.v1","schema":"dcent.nano3.recovery-capsule.v1"}\n'
    )
    with pytest.raises(Nano3RecoveryMediumError, match="repeats JSON key"):
        parse_nano3_recovery_capsule(duplicate)


def test_capsule_enforces_redundancy_and_canonical_medium_image_binding() -> None:
    record = _capsule()
    policy = record["recovery_policy"]
    assert isinstance(policy, dict)
    policy["minimum_verified_copies"] = 1
    with pytest.raises(Nano3RecoveryMediumError, match="integer in 2..8"):
        parse_nano3_recovery_capsule(canonical_nano3_recovery_capsule_bytes(record))

    record = _capsule()
    policy = record["recovery_policy"]
    assert isinstance(policy, dict)
    policy["medium_image_size_bytes"] = 1
    with pytest.raises(Nano3RecoveryMediumError, match="smaller than its declared artifacts"):
        parse_nano3_recovery_capsule(canonical_nano3_recovery_capsule_bytes(record))

    payload = _capsule_bytes()
    kwargs = _capsule_kwargs(payload)
    kwargs["expected_medium_image_size_bytes"] = _READBACK_BYTES + 1
    with pytest.raises(Nano3RecoveryMediumError, match="canonical medium image binding"):
        verify_nano3_recovery_capsule(**kwargs)


def test_receipt_real_signature_readback_and_non_authorizing_facts() -> None:
    result = _verify_receipt(
        _receipt(hashlib.sha256(_capsule_bytes()).hexdigest()), previous_counter=41
    )
    assert result.receipt.verification.bytes_read_back == _READBACK_BYTES
    assert result.receipt.verification.readback_sha256 == _READBACK_SHA256
    assert not hasattr(result, "signature_verified")
    assert not hasattr(result, "freshness_window_matched")
    assert not hasattr(result, "counter_step_matched")
    assert not hasattr(result, "medium_image_binding_matched")
    assert result.trusted_time_proven is False
    assert result.counter_persistence_proven is False
    assert result.physical_medium_identity_proven is False
    assert result.physical_durability_proven is False
    assert result.authorizes_device_contact is False
    assert result.authorizes_mutation is False


def test_verification_result_fixed_claims_are_not_constructor_inputs() -> None:
    capsule_parameters = set(inspect.signature(Nano3RecoveryCapsuleVerification).parameters)
    assert {
        "medium_image_binding_matched",
        "authorizes_device_contact",
        "authorizes_mutation",
        "physical_target_identity_proven",
        "device_contact",
    }.isdisjoint(capsule_parameters)

    receipt_parameters = set(inspect.signature(Nano3RecoveryMediumReceiptVerification).parameters)
    assert {
        "signature_verified",
        "freshness_window_matched",
        "counter_step_matched",
        "medium_image_binding_matched",
        "trusted_time_proven",
        "counter_persistence_proven",
        "physical_medium_identity_proven",
        "physical_durability_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
        "device_contact",
    }.isdisjoint(receipt_parameters)

    set_parameters = set(inspect.signature(Nano3RecoveryMediumSetVerification).parameters)
    assert {
        "copy_count_requirement_matched",
        "unique_receipt_facts_matched",
        "counter_chain_matched",
        "single_counter_domain_matched",
        "medium_image_binding_matched",
        "physical_media_distinctness_proven",
        "physical_durability_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
        "device_contact",
    }.isdisjoint(set_parameters)


def test_receipt_rejects_signature_session_and_medium_identity_substitution() -> None:
    receipt = _receipt(hashlib.sha256(_capsule_bytes()).hexdigest())
    payload = canonical_nano3_recovery_medium_receipt_bytes(receipt)
    kwargs = _receipt_kwargs(receipt, payload, previous_counter=41)
    tampered_signature = bytearray(kwargs["signature"])
    tampered_signature[0] ^= 1
    kwargs["signature"] = bytes(tampered_signature)
    with pytest.raises(Nano3RecoveryMediumError, match="signature is invalid"):
        verify_nano3_recovery_medium_receipt(**kwargs)

    kwargs = _receipt_kwargs(receipt, payload, previous_counter=41)
    kwargs["expected_session_id"] = "90000000-0000-4000-8000-000000000009"
    with pytest.raises(Nano3RecoveryMediumError, match="session/challenge"):
        verify_nano3_recovery_medium_receipt(**kwargs)

    kwargs = _receipt_kwargs(receipt, payload, previous_counter=41)
    kwargs["expected_medium_hardware_identity_digest"] = hashlib.sha256(b"other-medium").hexdigest()
    with pytest.raises(Nano3RecoveryMediumError, match="identity mismatch"):
        verify_nano3_recovery_medium_receipt(**kwargs)


def test_receipt_readback_digest_and_exact_bytes_are_mandatory() -> None:
    receipt = _receipt(hashlib.sha256(_capsule_bytes()).hexdigest())
    verification = receipt["verification"]
    assert isinstance(verification, dict)
    del verification["readback_sha256"]
    with pytest.raises(Nano3RecoveryMediumError, match="missing"):
        parse_nano3_recovery_medium_receipt(canonical_nano3_recovery_medium_receipt_bytes(receipt))
    signature = inspect.signature(verify_nano3_recovery_medium_receipt)
    assert (
        signature.parameters["expected_medium_image_size_bytes"].default is inspect.Parameter.empty
    )
    assert signature.parameters["expected_medium_image_sha256"].default is inspect.Parameter.empty


@pytest.mark.parametrize(
    ("argument", "value", "message"),
    (
        ("expected_medium_image_size_bytes", _READBACK_BYTES - 1, "image size"),
        (
            "expected_medium_image_sha256",
            hashlib.sha256(b"different").hexdigest(),
            "image digest",
        ),
    ),
)
def test_receipt_rejects_readback_mismatch(argument: str, value: object, message: str) -> None:
    receipt = _receipt(hashlib.sha256(_capsule_bytes()).hexdigest())
    payload = canonical_nano3_recovery_medium_receipt_bytes(receipt)
    medium = receipt["medium"]
    assert isinstance(medium, dict)
    kwargs: dict[str, object] = {
        "record_bytes": payload,
        "signature": _PRIVATE.sign(payload),
        "fixture_public_key": _PUBLIC,
        "expected_fixture_key_id": _KEY_ID,
        "expected_capsule_sha256": receipt["capsule_sha256"],
        "expected_medium_asset_id": medium["asset_id"],
        "expected_medium_manufacturer": "sandisk",
        "expected_medium_model": "ultra-fit-32gb",
        "expected_medium_hardware_identity_digest": medium["hardware_identity_digest"],
        "expected_fixture_asset_id": "fixture-0001",
        "expected_counter_domain": "fixture-0001-recovery-medium",
        "expected_session_id": _SESSION_ID,
        "expected_host_challenge": _CHALLENGE,
        "trusted_previous_fixture_counter": 41,
        "verification_time_utc": _NOW + 20,
        "expected_medium_image_size_bytes": _READBACK_BYTES,
        "expected_medium_image_sha256": _READBACK_SHA256,
    }
    kwargs[argument] = value
    with pytest.raises(Nano3RecoveryMediumError, match=message):
        verify_nano3_recovery_medium_receipt(**kwargs)


@pytest.mark.parametrize("previous", (40, 42))
def test_receipt_counter_requires_exact_trusted_plus_one(previous: int) -> None:
    with pytest.raises(Nano3RecoveryMediumError, match="exactly one"):
        _verify_receipt(
            _receipt(hashlib.sha256(_capsule_bytes()).hexdigest()),
            previous_counter=previous,
        )


def test_receipt_counter_has_no_default() -> None:
    parameter = inspect.signature(verify_nano3_recovery_medium_receipt).parameters[
        "trusted_previous_fixture_counter"
    ]
    assert parameter.default is inspect.Parameter.empty


@pytest.mark.parametrize("verification_time", (_NOW - 1, _NOW + 120))
def test_receipt_rejects_stale_verification_time(verification_time: int) -> None:
    with pytest.raises(Nano3RecoveryMediumError, match="not fresh"):
        _verify_receipt(
            _receipt(hashlib.sha256(_capsule_bytes()).hexdigest()),
            previous_counter=41,
            verification_time=verification_time,
        )


def test_receipt_rejects_future_verified_at_relative_to_verifier_time() -> None:
    receipt = _receipt(hashlib.sha256(_capsule_bytes()).hexdigest())
    verification = receipt["verification"]
    assert isinstance(verification, dict)
    verification["verified_at_utc"] = _NOW + 21
    with pytest.raises(Nano3RecoveryMediumError, match="cannot occur after"):
        _verify_receipt(
            receipt,
            previous_counter=41,
            verification_time=_NOW + 20,
        )


def test_receipt_rejects_one_byte_even_when_caller_claims_it_is_expected() -> None:
    receipt = _receipt(hashlib.sha256(_capsule_bytes()).hexdigest())
    verification = receipt["verification"]
    assert isinstance(verification, dict)
    verification["bytes_read_back"] = 1
    verification["readback_sha256"] = hashlib.sha256(b"x").hexdigest()
    payload = canonical_nano3_recovery_medium_receipt_bytes(receipt)
    kwargs = _receipt_kwargs(receipt, payload, previous_counter=41)
    kwargs["expected_medium_image_size_bytes"] = 1
    kwargs["expected_medium_image_sha256"] = verification["readback_sha256"]
    with pytest.raises(Nano3RecoveryMediumError, match="134217728"):
        verify_nano3_recovery_medium_receipt(**kwargs)
    assert NANO3_RECOVERY_MEDIUM_IMAGE_MIN_BYTES == 134_217_728


def test_receipt_rejects_long_ttl_and_wrong_session_challenge() -> None:
    receipt = _receipt(hashlib.sha256(_capsule_bytes()).hexdigest())
    validity = receipt["validity"]
    assert isinstance(validity, dict)
    validity["expires_at_utc"] = _NOW + 301
    with pytest.raises(Nano3RecoveryMediumError, match="TTL"):
        parse_nano3_recovery_medium_receipt(canonical_nano3_recovery_medium_receipt_bytes(receipt))
    receipt = _receipt(hashlib.sha256(_capsule_bytes()).hexdigest())
    payload = canonical_nano3_recovery_medium_receipt_bytes(receipt)
    medium = receipt["medium"]
    assert isinstance(medium, dict)
    with pytest.raises(Nano3RecoveryMediumError, match="session/challenge"):
        verify_nano3_recovery_medium_receipt(
            record_bytes=payload,
            signature=_PRIVATE.sign(payload),
            fixture_public_key=_PUBLIC,
            expected_fixture_key_id=_KEY_ID,
            expected_capsule_sha256=str(receipt["capsule_sha256"]),
            expected_medium_asset_id=str(medium["asset_id"]),
            expected_medium_manufacturer="sandisk",
            expected_medium_model="ultra-fit-32gb",
            expected_medium_hardware_identity_digest=str(medium["hardware_identity_digest"]),
            expected_fixture_asset_id="fixture-0001",
            expected_counter_domain="fixture-0001-recovery-medium",
            expected_session_id=_SESSION_ID,
            expected_host_challenge=hashlib.sha256(b"wrong").hexdigest(),
            trusted_previous_fixture_counter=41,
            verification_time_utc=_NOW + 20,
            expected_medium_image_size_bytes=_READBACK_BYTES,
            expected_medium_image_sha256=_READBACK_SHA256,
        )


@pytest.mark.parametrize(
    ("section", "field"),
    (
        ("verification", "full_write_completed"),
        ("verification", "flush_completed"),
        ("verification", "full_readback_completed"),
        ("durable_commits", "independent_from_flash_host"),
        ("durable_commits", "receipt_committed_to_medium"),
        ("durable_commits", "fixture_secure_log_committed"),
        ("durable_commits", "medium_presence_latched"),
    ),
)
def test_receipt_requires_each_signed_completion_fact(section: str, field: str) -> None:
    receipt = _receipt(hashlib.sha256(_capsule_bytes()).hexdigest())
    selected = receipt[section]
    assert isinstance(selected, dict)
    selected[field] = False
    with pytest.raises(Nano3RecoveryMediumError, match="exactly true"):
        parse_nano3_recovery_medium_receipt(canonical_nano3_recovery_medium_receipt_bytes(receipt))


def test_receipt_hardware_identity_is_digest_contract_not_raw_serial() -> None:
    receipt = _receipt(hashlib.sha256(_capsule_bytes()).hexdigest())
    medium = receipt["medium"]
    assert isinstance(medium, dict)
    medium["hardware_identity_digest"] = "usb-serial-a1b2c3"
    with pytest.raises(Nano3RecoveryMediumError, match="SHA-256"):
        parse_nano3_recovery_medium_receipt(canonical_nano3_recovery_medium_receipt_bytes(receipt))


def test_aggregate_enforces_minimum_distinct_signed_medium_identities() -> None:
    capsule_sha256 = hashlib.sha256(_capsule_bytes()).hexdigest()
    first = _receipt(capsule_sha256, fixture_counter=42)
    second = _receipt(
        capsule_sha256,
        medium_asset_id="recovery-medium-0002",
        fixture_counter=43,
        receipt_id="30000000-0000-4000-8000-000000000003",
        session_id="40000000-0000-4000-8000-000000000004",
    )
    result = verify_nano3_recovery_medium_set(**_set_kwargs((first, second)))
    assert result.distinct_verified_copies == 2
    assert result.minimum_verified_copies == 2
    assert not hasattr(result, "unique_receipt_facts_matched")
    assert not hasattr(result, "counter_chain_matched")
    assert not hasattr(result, "single_counter_domain_matched")
    assert not hasattr(result, "medium_image_binding_matched")
    assert result.physical_media_distinctness_proven is False
    assert result.authorizes_mutation is False
    assert [item.receipt.verification.fixture_counter for item in result.receipts] == [42, 43]
    with pytest.raises(Nano3RecoveryMediumError, match="minimum_verified_copies"):
        verify_nano3_recovery_medium_set(**_set_kwargs((first,)))


def test_aggregate_rejects_duplicate_signed_medium_identity() -> None:
    capsule_sha256 = hashlib.sha256(_capsule_bytes()).hexdigest()
    first = _receipt(capsule_sha256, fixture_counter=42)
    duplicate_identity = _receipt(
        capsule_sha256,
        fixture_counter=43,
        receipt_id="30000000-0000-4000-8000-000000000003",
        session_id="40000000-0000-4000-8000-000000000004",
    )
    with pytest.raises(Nano3RecoveryMediumError, match="distinct"):
        verify_nano3_recovery_medium_set(**_set_kwargs((first, duplicate_identity)))


@pytest.mark.parametrize("duplicate_fact", ("receipt_id", "session_id"))
def test_aggregate_rejects_duplicate_receipt_or_session_fact(
    duplicate_fact: str,
) -> None:
    capsule_sha256 = hashlib.sha256(_capsule_bytes()).hexdigest()
    first = _receipt(capsule_sha256, fixture_counter=42)
    second_kwargs: dict[str, object] = {
        "medium_asset_id": "recovery-medium-0002",
        "fixture_counter": 43,
        "receipt_id": "30000000-0000-4000-8000-000000000003",
        "session_id": "40000000-0000-4000-8000-000000000004",
    }
    if duplicate_fact == "receipt_id":
        second_kwargs["receipt_id"] = first["receipt_id"]
    else:
        session = first["session"]
        assert isinstance(session, dict)
        second_kwargs["session_id"] = session["session_id"]
    second = _receipt(capsule_sha256, **second_kwargs)
    with pytest.raises(Nano3RecoveryMediumError, match="unique receipt and session"):
        verify_nano3_recovery_medium_set(**_set_kwargs((first, second)))


@pytest.mark.parametrize("second_counter", (42, 44))
def test_aggregate_rejects_replayed_or_skipped_counter_chain(
    second_counter: int,
) -> None:
    capsule_sha256 = hashlib.sha256(_capsule_bytes()).hexdigest()
    first = _receipt(capsule_sha256, fixture_counter=42)
    second = _receipt(
        capsule_sha256,
        medium_asset_id="recovery-medium-0002",
        fixture_counter=second_counter,
        receipt_id="30000000-0000-4000-8000-000000000003",
        session_id="40000000-0000-4000-8000-000000000004",
    )
    with pytest.raises(Nano3RecoveryMediumError, match="exactly one"):
        verify_nano3_recovery_medium_set(**_set_kwargs((first, second)))


def test_aggregate_rejects_mixed_counter_domain() -> None:
    capsule_sha256 = hashlib.sha256(_capsule_bytes()).hexdigest()
    first = _receipt(capsule_sha256, fixture_counter=42)
    second = _receipt(
        capsule_sha256,
        medium_asset_id="recovery-medium-0002",
        fixture_counter=43,
        receipt_id="30000000-0000-4000-8000-000000000003",
        session_id="40000000-0000-4000-8000-000000000004",
    )
    fixture = second["fixture"]
    assert isinstance(fixture, dict)
    fixture["counter_domain"] = "fixture-0001-other-domain"
    with pytest.raises(Nano3RecoveryMediumError, match="identity mismatch"):
        verify_nano3_recovery_medium_set(**_set_kwargs((first, second)))


def test_aggregate_internally_reverifies_raw_capsule_and_receipt_evidence() -> None:
    capsule_sha256 = hashlib.sha256(_capsule_bytes()).hexdigest()
    first = _receipt(capsule_sha256, fixture_counter=42)
    second = _receipt(
        capsule_sha256,
        medium_asset_id="recovery-medium-0002",
        fixture_counter=43,
        receipt_id="30000000-0000-4000-8000-000000000003",
        session_id="40000000-0000-4000-8000-000000000004",
    )
    kwargs = _set_kwargs((first, second))
    expected_capsule = kwargs["capsule_expected_bindings"]
    assert isinstance(expected_capsule, Nano3RecoveryCapsuleExpectedBindings)
    kwargs["capsule_expected_bindings"] = Nano3RecoveryCapsuleExpectedBindings(
        **{
            **expected_capsule.__dict__,
            "capsule_sha256": hashlib.sha256(b"wrong-capsule").hexdigest(),
        }
    )
    with pytest.raises(Nano3RecoveryMediumError, match="digest mismatch"):
        verify_nano3_recovery_medium_set(**kwargs)

    kwargs = _set_kwargs((first, second))
    signatures = list(kwargs["receipt_signatures"])
    tampered_signature = bytearray(signatures[1])
    tampered_signature[0] ^= 1
    signatures[1] = bytes(tampered_signature)
    kwargs["receipt_signatures"] = tuple(signatures)
    with pytest.raises(Nano3RecoveryMediumError, match="signature is invalid"):
        verify_nano3_recovery_medium_set(**kwargs)

    kwargs = _set_kwargs((first, second))
    expectations = list(kwargs["receipt_expected_bindings"])
    expected_second = expectations[1]
    assert isinstance(expected_second, Nano3RecoveryMediumReceiptExpectedBindings)
    expectations[1] = Nano3RecoveryMediumReceiptExpectedBindings(
        medium_asset_id="recovery-medium-attacker",
        medium_manufacturer=expected_second.medium_manufacturer,
        medium_model=expected_second.medium_model,
        medium_hardware_identity_digest=expected_second.medium_hardware_identity_digest,
        session_id=expected_second.session_id,
    )
    kwargs["receipt_expected_bindings"] = tuple(expectations)
    with pytest.raises(Nano3RecoveryMediumError, match="identity mismatch"):
        verify_nano3_recovery_medium_set(**kwargs)


def test_aggregate_api_eliminates_verification_object_capability_inputs() -> None:
    parameters = inspect.signature(verify_nano3_recovery_medium_set).parameters
    assert "capsule_verification" not in parameters
    assert "receipt_verifications" not in parameters
    assert {
        "capsule_record_bytes",
        "capsule_expected_bindings",
        "receipt_record_bytes",
        "receipt_signatures",
        "receipt_expected_bindings",
    }.issubset(parameters)
