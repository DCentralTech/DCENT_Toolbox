# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import sys

import hashlib
import json
import uuid
from dataclasses import fields, replace
from pathlib import Path
from typing import Dict, Mapping, Optional, Tuple

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_recovery_medium_v2 as v2


NOW = 2_000_000_000
PREFIX_SIZE = 16 * 1024 * 1024
JOURNAL_SIZE = 64 * 1024
PREDECESSOR_COUNTER = 100
ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493
MIXED_ORDER_POINT = bytes.fromhex(
    "998b978783ff63c9d999815d79938d308f255c0578586c297bdcf8d4eb99118a"
)


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def _uuid(number: int) -> str:
    return str(uuid.UUID(int=number))


def _key(label: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode("ascii")).digest())


CAPSULE_KEY = _key("capsule-v2")
CHECKPOINT_KEY = _key("checkpoint-v2")
PRIMARY_KEY = _key("primary-v2")
SECONDARY_KEY = _key("secondary-v2")


def _public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _key_id(key: Ed25519PrivateKey) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _signer(key: Ed25519PrivateKey, role: str, purpose: str) -> v2.Nano3RecoverySignerV2:
    return v2.Nano3RecoverySignerV2(
        algorithm="ed25519",
        key_id=_key_id(key),
        role=role,
        purpose=purpose,
        signature_format="detached-raw-64",
        detached=True,
    )


def _authorization(
    key: Ed25519PrivateKey, role: str, purpose: str
) -> v2.Nano3RecoveryRoleAuthorizationV2:
    return _authorization_for_public(_public(key), role, purpose)


def _authorization_for_public(
    public_key: bytes, role: str, purpose: str
) -> v2.Nano3RecoveryRoleAuthorizationV2:
    digest = hashlib.sha256(public_key).hexdigest()
    return v2.Nano3RecoveryRoleAuthorizationV2(
        role=role,
        purpose=purpose,
        key_id="ed25519-sha256:" + digest,
        public_key_sha256=digest,
    )


class Bundle:
    capsule: v2.Nano3RecoveryCapsuleV2
    predecessor: v2.Nano3RecoveryPredecessorCheckpointV2
    current: v2.Nano3RecoveryCurrentCheckpointV2
    receipts: Tuple[v2.Nano3RecoveryMediumReceiptV2, v2.Nano3RecoveryMediumReceiptV2]
    capsule_raw: bytes
    predecessor_raw: bytes
    current_raw: bytes
    receipt_raw: Tuple[bytes, bytes]
    expected: v2.Nano3RecoveryMediumSetV2ExpectedBindings


def _bundle(
    *,
    capsule_expires_at: int = NOW + 300,
    receipt_expires_at: int = NOW + 200,
    second_counter_step: int = 1,
    second_campaign_id: Optional[str] = None,
    second_prefix_size: Optional[int] = None,
    alias_attestation: bool = False,
    current_committed_at: int = NOW - 30,
    current_receipt_hash_override: Optional[Tuple[str, str]] = None,
    first_acquired_at: int = NOW - 65,
    second_acquired_at: int = NOW - 45,
    capsule_observed_at: int = NOW - 90,
    predecessor_issued_at: int = NOW - 90,
    predecessor_observed_at: int = NOW - 80,
    first_issued_at: int = NOW - 70,
    first_observed_at: int = NOW - 60,
    second_issued_at: int = NOW - 50,
    second_observed_at: int = NOW - 40,
    current_issued_at: Optional[int] = None,
    current_observed_at: Optional[int] = None,
    same_checkpoint_id: bool = False,
) -> Bundle:
    result = Bundle()
    campaign_id = _uuid(1)
    host_challenge = _sha("campaign-challenge")
    layout = v2.Nano3RecoveryPayloadLayoutV2(
        profile=v2.NANO3_RECOVERY_PAYLOAD_PROFILE,
        immutable_payload_prefix_offset_bytes=0,
        immutable_payload_prefix_size_bytes=PREFIX_SIZE,
        immutable_payload_prefix_sha256=_sha("immutable-prefix"),
        receipt_journal_offset=PREFIX_SIZE,
        receipt_journal_size_bytes=JOURNAL_SIZE,
        receipt_journal_status=v2.NANO3_RECOVERY_JOURNAL_STATUS,
        read_range_semantics=v2.NANO3_RECOVERY_READ_RANGE_SEMANTICS,
    )
    result.capsule = v2.Nano3RecoveryCapsuleV2(
        schema=v2.NANO3_RECOVERY_CAPSULE_V2_SCHEMA,
        domain=v2.NANO3_RECOVERY_CAPSULE_V2_SCHEMA,
        capsule_id=_uuid(2),
        campaign_id=campaign_id,
        host_challenge=host_challenge,
        release=v2.Nano3RecoveryReleaseV2(
            manifest_sha256=_sha("manifest"),
            image_sha256=_sha("image"),
            qualification_record_sha256=_sha("qualification"),
            release_generation=7,
        ),
        target=v2.Nano3RecoveryTargetV2(
            manufacturer="canaan",
            model="avalon-nano3",
            model_profile_revision="nano3-kdimg-release-r1-recovery-master",
            hardware_revision="nano3-rev-observed-01",
            unit_asset_id="nano3-unit-asset-01",
            manufacturer_identity_evidence_sha256=_sha("manufacturer-evidence"),
        ),
        payload=layout,
        independence_class=v2.NANO3_RECOVERY_INDEPENDENCE_CLASS,
        minimum_verified_copies=2,
        manual_brom_recovery_required=True,
        automatic_rollback_proven=False,
        validity=v2.Nano3RecoveryValidityV2(
            NOW - 100,
            capsule_observed_at,
            capsule_expires_at,
        ),
        signer=_signer(
            CAPSULE_KEY,
            v2.NANO3_RECOVERY_CAPSULE_ROLE,
            v2.NANO3_RECOVERY_CAPSULE_PURPOSE,
        ),
    )
    result.capsule_raw = v2.build_nano3_recovery_capsule_v2(capsule=result.capsule)
    capsule_sha = hashlib.sha256(result.capsule_raw).hexdigest()

    result.predecessor = v2.Nano3RecoveryPredecessorCheckpointV2(
        schema=v2.NANO3_RECOVERY_PREDECESSOR_CHECKPOINT_V2_SCHEMA,
        domain=v2.NANO3_RECOVERY_PREDECESSOR_CHECKPOINT_V2_SCHEMA,
        checkpoint_id=_uuid(3),
        campaign_id=campaign_id,
        host_challenge=host_challenge,
        fixture_asset_id="fixture-asset-01",
        controller_asset_id="fixture-controller-01",
        counter_domain="nano3-recovery-counter-domain-01",
        fixture_counter=PREDECESSOR_COUNTER,
        committed_at_utc=NOW - 80,
        outcome=v2.NANO3_RECOVERY_CHECKPOINT_OUTCOME,
        validity=v2.Nano3RecoveryValidityV2(
            predecessor_issued_at,
            predecessor_observed_at,
            NOW + 300,
        ),
        signer=_signer(
            CHECKPOINT_KEY,
            v2.NANO3_RECOVERY_CHECKPOINT_ROLE,
            v2.NANO3_RECOVERY_PREDECESSOR_PURPOSE,
        ),
    )
    result.predecessor_raw = v2.build_nano3_recovery_predecessor_checkpoint_v2(
        checkpoint=result.predecessor
    )
    predecessor_sha = hashlib.sha256(result.predecessor_raw).hexdigest()
    current_checkpoint_id = result.predecessor.checkpoint_id if same_checkpoint_id else _uuid(4)

    def receipt(index: int) -> v2.Nano3RecoveryMediumReceiptV2:
        role = v2.NANO3_RECOVERY_MEDIUM_ROLES[index]
        campaign = second_campaign_id if index == 1 and second_campaign_id else campaign_id
        asset_id = f"medium-asset-{index + 1}"
        serial = f"medium-serial-{index + 1}"
        manufacturer = "media-manufacturer-a" if index == 0 else "media-manufacturer-b"
        model = "media-model-a" if index == 0 else "media-model-b"
        attestation_id = _uuid(10 if alias_attestation else 10 + index)
        attestation_evidence = _sha(
            "attestation-evidence-0" if alias_attestation else f"attestation-evidence-{index}"
        )
        attestation_binding = v2.nano3_recovery_medium_attestation_binding_sha256(
            campaign_id=campaign,
            role=role,
            asset_id=asset_id,
            serial=serial,
            manufacturer=manufacturer,
            model=model,
            attestation_id=attestation_id,
            attestation_evidence_sha256=attestation_evidence,
        )
        correlation = v2.nano3_recovery_medium_correlation_sha256(
            campaign_id=campaign,
            role=role,
            asset_id=asset_id,
            serial=serial,
            manufacturer=manufacturer,
            model=model,
            attestation_binding_sha256=attestation_binding,
        )
        prefix_size = second_prefix_size if index == 1 and second_prefix_size else PREFIX_SIZE
        prefix_sha = (
            _sha("other-prefix")
            if prefix_size != PREFIX_SIZE
            else layout.immutable_payload_prefix_sha256
        )
        readback = v2.Nano3RecoveryReadbackV2(
            acquisition_id=_uuid(20 + index),
            acquired_at_utc=(first_acquired_at, second_acquired_at)[index],
            acquisition_digest=_sha(f"acquisition-{index}"),
            read_offset_bytes=0,
            bytes_read_back=prefix_size,
            readback_sha256=prefix_sha,
            immutable_payload_prefix_offset_bytes=0,
            immutable_payload_prefix_size_bytes=prefix_size,
            immutable_payload_prefix_sha256=prefix_sha,
            receipt_journal_offset=prefix_size,
            receipt_journal_size_bytes=JOURNAL_SIZE,
            receipt_journal_status=v2.NANO3_RECOVERY_JOURNAL_STATUS,
            completion_state=v2.NANO3_RECOVERY_READBACK_STATE,
        )
        counter = (
            PREDECESSOR_COUNTER + 1 if index == 0 else PREDECESSOR_COUNTER + 1 + second_counter_step
        )
        key = PRIMARY_KEY if index == 0 else SECONDARY_KEY
        issued = (first_issued_at, second_issued_at)[index]
        observed = (first_observed_at, second_observed_at)[index]
        return v2.Nano3RecoveryMediumReceiptV2(
            schema=v2.NANO3_RECOVERY_RECEIPT_V2_SCHEMA,
            domain=v2.NANO3_RECOVERY_RECEIPT_V2_SCHEMA,
            receipt_id=_uuid(30 + index),
            capsule_sha256=capsule_sha,
            campaign_id=campaign,
            medium=v2.Nano3RecoveryMediumIdentityV2(
                role=role,
                asset_id=asset_id,
                serial=serial,
                manufacturer=manufacturer,
                model=model,
                correlation_method=v2.NANO3_RECOVERY_CORRELATION_METHOD,
                medium_correlation_sha256=correlation,
                attestation_id=attestation_id,
                attestation_method=v2.NANO3_RECOVERY_ATTESTATION_METHOD,
                attestation_evidence_sha256=attestation_evidence,
                attestation_binding_sha256=attestation_binding,
            ),
            fixture_asset_id=result.predecessor.fixture_asset_id,
            controller_asset_id=result.predecessor.controller_asset_id,
            counter_domain=result.predecessor.counter_domain,
            fixture_counter=counter,
            session_id=_uuid(40 + index),
            host_challenge=host_challenge,
            checkpoints=v2.Nano3RecoveryCheckpointReferencesV2(
                predecessor_checkpoint_id=result.predecessor.checkpoint_id,
                predecessor_checkpoint_sha256=predecessor_sha,
                current_checkpoint_id=current_checkpoint_id,
            ),
            readback=readback,
            validity=v2.Nano3RecoveryValidityV2(issued, observed, receipt_expires_at + index),
            signer=_signer(
                key, v2.NANO3_RECOVERY_RECEIPT_ROLES[index], v2.NANO3_RECOVERY_RECEIPT_PURPOSE
            ),
        )

    result.receipts = (receipt(0), receipt(1))
    result.receipt_raw = tuple(
        v2.build_nano3_recovery_medium_receipt_v2(receipt=item) for item in result.receipts
    )  # type: ignore[assignment]
    receipt_hashes = tuple(hashlib.sha256(raw).hexdigest() for raw in result.receipt_raw)
    current_hashes = current_receipt_hash_override or (receipt_hashes[0], receipt_hashes[1])
    result.current = v2.Nano3RecoveryCurrentCheckpointV2(
        schema=v2.NANO3_RECOVERY_CURRENT_CHECKPOINT_V2_SCHEMA,
        domain=v2.NANO3_RECOVERY_CURRENT_CHECKPOINT_V2_SCHEMA,
        checkpoint_id=current_checkpoint_id,
        campaign_id=campaign_id,
        host_challenge=host_challenge,
        fixture_asset_id=result.predecessor.fixture_asset_id,
        controller_asset_id=result.predecessor.controller_asset_id,
        counter_domain=result.predecessor.counter_domain,
        fixture_counter=result.receipts[1].fixture_counter,
        predecessor_checkpoint_id=result.predecessor.checkpoint_id,
        predecessor_checkpoint_sha256=predecessor_sha,
        predecessor_counter=PREDECESSOR_COUNTER,
        covered_receipt_count=2,
        receipt_sha256s=current_hashes,
        committed_at_utc=current_committed_at,
        outcome=v2.NANO3_RECOVERY_CHECKPOINT_OUTCOME,
        validity=v2.Nano3RecoveryValidityV2(
            current_issued_at if current_issued_at is not None else current_committed_at - 2,
            current_observed_at if current_observed_at is not None else current_committed_at,
            NOW + 300,
        ),
        signer=_signer(
            CHECKPOINT_KEY,
            v2.NANO3_RECOVERY_CHECKPOINT_ROLE,
            v2.NANO3_RECOVERY_CURRENT_PURPOSE,
        ),
    )
    result.current_raw = v2.build_nano3_recovery_current_checkpoint_v2(checkpoint=result.current)
    result.expected = v2.Nano3RecoveryMediumSetV2ExpectedBindings(
        capsule=result.capsule,
        capsule_authorization=_authorization(
            CAPSULE_KEY,
            v2.NANO3_RECOVERY_CAPSULE_ROLE,
            v2.NANO3_RECOVERY_CAPSULE_PURPOSE,
        ),
        predecessor_checkpoint=result.predecessor,
        predecessor_checkpoint_authorization=_authorization(
            CHECKPOINT_KEY,
            v2.NANO3_RECOVERY_CHECKPOINT_ROLE,
            v2.NANO3_RECOVERY_PREDECESSOR_PURPOSE,
        ),
        current_checkpoint=result.current,
        current_checkpoint_authorization=_authorization(
            CHECKPOINT_KEY,
            v2.NANO3_RECOVERY_CHECKPOINT_ROLE,
            v2.NANO3_RECOVERY_CURRENT_PURPOSE,
        ),
        receipts=result.receipts,
        receipt_authorizations=(
            _authorization(
                PRIMARY_KEY,
                v2.NANO3_RECOVERY_RECEIPT_ROLES[0],
                v2.NANO3_RECOVERY_RECEIPT_PURPOSE,
            ),
            _authorization(
                SECONDARY_KEY,
                v2.NANO3_RECOVERY_RECEIPT_ROLES[1],
                v2.NANO3_RECOVERY_RECEIPT_PURPOSE,
            ),
        ),
    )
    return result


def _verify(
    bundle: Optional[Bundle] = None, **overrides: object
) -> v2.Nano3RecoveryMediumSetV2Verification:
    value = bundle or _bundle()
    arguments: Dict[str, object] = {
        "capsule_record_bytes": value.capsule_raw,
        "capsule_signature": CAPSULE_KEY.sign(value.capsule_raw),
        "capsule_public_key": _public(CAPSULE_KEY),
        "predecessor_checkpoint_record_bytes": value.predecessor_raw,
        "predecessor_checkpoint_signature": CHECKPOINT_KEY.sign(value.predecessor_raw),
        "predecessor_checkpoint_public_key": _public(CHECKPOINT_KEY),
        "current_checkpoint_record_bytes": value.current_raw,
        "current_checkpoint_signature": CHECKPOINT_KEY.sign(value.current_raw),
        "current_checkpoint_public_key": _public(CHECKPOINT_KEY),
        "receipt_record_bytes": value.receipt_raw,
        "receipt_signatures": (
            PRIMARY_KEY.sign(value.receipt_raw[0]),
            SECONDARY_KEY.sign(value.receipt_raw[1]),
        ),
        "receipt_public_keys": (_public(PRIMARY_KEY), _public(SECONDARY_KEY)),
        "expected_bindings": value.expected,
        "verification_time_utc": NOW,
    }
    arguments.update(overrides)
    return v2.verify_nano3_recovery_medium_set_v2(**arguments)  # type: ignore[arg-type]


def _decode(raw: bytes) -> Dict[str, object]:
    value = json.loads(raw.decode("ascii"))
    assert isinstance(value, dict)
    return value


def _encode(value: Mapping[str, object]) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def test_round_trip_is_non_authorizing_and_binds_exact_ranges() -> None:
    bundle = _bundle()
    result = _verify(bundle)
    assert result.capsule.payload.immutable_payload_prefix_offset_bytes == 0
    assert result.capsule.payload.receipt_journal_offset == PREFIX_SIZE
    assert result.receipts[0].readback.bytes_read_back == PREFIX_SIZE
    assert result.receipts[0].readback.receipt_journal_status == "opaque-unverified"
    assert result.device_contact == "none"
    for name in (
        "trusted_time_proven",
        "capsule_key_trusted",
        "checkpoint_key_trusted",
        "receipt_keys_trusted",
        "fixture_keys_trusted",
        "medium_attestation_evidence_authenticity_proven",
        "physical_medium_identity_proven",
        "physical_media_distinctness_proven",
        "immutable_prefix_readback_authenticity_proven",
        "physical_readback_proven",
        "physical_durability_proven",
        "counter_persistence_proven",
        "checkpoint_persistence_proven",
        "authorizes_device_contact",
        "authorizes_erase",
        "authorizes_mutation",
    ):
        assert getattr(result, name) is False


def test_result_positive_flags_cannot_be_constructed() -> None:
    result = _verify()
    names = {item.name for item in fields(result)}
    assert not any("signature_verified" in name for name in names)
    replace_error = TypeError if sys.version_info >= (3, 13) else ValueError
    with pytest.raises(replace_error):
        replace(result, physical_readback_proven=True)


@pytest.mark.parametrize(
    ("parser", "schema"),
    (
        (v2.parse_nano3_recovery_capsule_v2, "dcent.nano3.recovery-capsule.v1"),
        (v2.parse_nano3_recovery_medium_receipt_v2, "dcent.nano3.recovery-medium-receipt.v1"),
        (
            v2.parse_nano3_recovery_predecessor_checkpoint_v2,
            "dcent.nano3.recovery-predecessor-checkpoint.v1",
        ),
        (
            v2.parse_nano3_recovery_current_checkpoint_v2,
            "dcent.nano3.recovery-current-checkpoint.v1",
        ),
    ),
)
def test_legacy_v1_is_never_accepted_as_v2(parser: object, schema: str) -> None:
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="legacy|unknown"):
        parser(_encode({"schema": schema, "domain": schema}))  # type: ignore[operator]


@pytest.mark.parametrize(
    "raw",
    (
        b"{}\n",
        b'{"x":1,"x":2}\n',
        b'{"x":1.0}\n',
        b'{"x":NaN}\n',
        b"\xff\n",
        b'{"x":1}',
        b"[]\n",
    ),
)
def test_malformed_and_noncanonical_inputs_fail_closed(raw: bytes) -> None:
    with pytest.raises(v2.Nano3RecoveryMediumV2Error):
        v2.parse_nano3_recovery_capsule_v2(raw)


def test_unknown_keys_and_depth_bombs_fail_closed() -> None:
    root = _decode(_bundle().capsule_raw)
    root["unexpected"] = "value"
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="keys mismatch"):
        v2.parse_nano3_recovery_capsule_v2(_encode(root))
    nested: object = 0
    for _ in range(v2.NANO3_RECOVERY_MAX_JSON_DEPTH + 2):
        nested = [nested]
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="nesting"):
        v2.parse_nano3_recovery_capsule_v2(_encode({"x": nested}))


def test_bool_as_int_is_rejected() -> None:
    root = _decode(_bundle().capsule_raw)
    root["minimum_verified_copies"] = True
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="integer"):
        v2.parse_nano3_recovery_capsule_v2(_encode(root))


@pytest.mark.parametrize(
    ("field_name", "value"),
    (
        ("immutable_payload_prefix_offset_bytes", 1),
        ("immutable_payload_prefix_size_bytes", PREFIX_SIZE + 1),
        ("receipt_journal_offset", PREFIX_SIZE + v2.NANO3_RECOVERY_ALIGNMENT_BYTES),
        ("receipt_journal_size_bytes", JOURNAL_SIZE + 1),
        ("receipt_journal_status", "verified"),
        ("read_range_semantics", "whole-medium"),
    ),
)
def test_capsule_prefix_and_opaque_journal_geometry_is_exact(
    field_name: str, value: object
) -> None:
    root = _decode(_bundle().capsule_raw)
    payload = root["payload"]
    assert isinstance(payload, dict)
    payload[field_name] = value
    with pytest.raises(v2.Nano3RecoveryMediumV2Error):
        v2.parse_nano3_recovery_capsule_v2(_encode(root))


@pytest.mark.parametrize(
    ("field_name", "value"),
    (
        ("read_offset_bytes", 1),
        ("bytes_read_back", PREFIX_SIZE - v2.NANO3_RECOVERY_ALIGNMENT_BYTES),
        ("readback_sha256", _sha("wrong-readback")),
        ("immutable_payload_prefix_sha256", _sha("wrong-immutable-prefix")),
        ("immutable_payload_prefix_offset_bytes", v2.NANO3_RECOVERY_ALIGNMENT_BYTES),
        ("immutable_payload_prefix_size_bytes", PREFIX_SIZE + v2.NANO3_RECOVERY_ALIGNMENT_BYTES),
        ("receipt_journal_status", "verified"),
        ("completion_state", "complete"),
    ),
)
def test_receipt_readback_is_exact_bounded_prefix_only(field_name: str, value: object) -> None:
    root = _decode(_bundle().receipt_raw[0])
    readback = root["readback"]
    assert isinstance(readback, dict)
    readback[field_name] = value
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="bounded|exactly|integer"):
        v2.parse_nano3_recovery_medium_receipt_v2(_encode(root))


def test_receipt_prefix_must_equal_independently_bound_capsule() -> None:
    bundle = _bundle(second_prefix_size=PREFIX_SIZE + v2.NANO3_RECOVERY_ALIGNMENT_BYTES)
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="capsule prefix"):
        _verify(bundle)


def test_campaign_substitution_fails_even_with_valid_signatures_and_expectations() -> None:
    bundle = _bundle(second_campaign_id=_uuid(999))
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="campaign"):
        _verify(bundle)


def test_attestation_and_correlation_are_recomputed() -> None:
    root = _decode(_bundle().receipt_raw[0])
    medium = root["medium"]
    assert isinstance(medium, dict)
    medium["attestation_binding_sha256"] = _sha("forged-attestation-binding")
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="attestation/correlation"):
        v2.parse_nano3_recovery_medium_receipt_v2(_encode(root))


def test_underlying_attestations_must_be_distinct() -> None:
    bundle = _bundle(alias_attestation=True)
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="attestation"):
        _verify(bundle)


def test_exact_two_medium_sets_are_required() -> None:
    bundle = _bundle()
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="exactly two"):
        _verify(
            bundle,
            receipt_record_bytes=(bundle.receipt_raw[0],),
            receipt_signatures=(PRIMARY_KEY.sign(bundle.receipt_raw[0]),),
            receipt_public_keys=(_public(PRIMARY_KEY),),
        )
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="exactly two"):
        _verify(
            bundle,
            receipt_record_bytes=(*bundle.receipt_raw, bundle.receipt_raw[0]),
            receipt_signatures=(b"x" * 64, b"y" * 64, b"z" * 64),
            receipt_public_keys=(
                _public(PRIMARY_KEY),
                _public(SECONDARY_KEY),
                _public(PRIMARY_KEY),
            ),
        )


def test_counter_progression_is_exact_plus_one() -> None:
    bundle = _bundle(second_counter_step=2)
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match=r"exact \+1"):
        _verify(bundle)


def test_current_checkpoint_binds_exact_raw_receipt_hashes() -> None:
    bundle = _bundle(current_receipt_hash_override=(_sha("wrong-0"), _sha("wrong-1")))
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match=r"exact \+1"):
        _verify(bundle)


def test_current_checkpoint_must_follow_both_signed_receipt_observations() -> None:
    bundle = _bundle(current_committed_at=NOW - 41)
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="chronology"):
        _verify(bundle)


def test_checkpoint_reference_substitution_fails() -> None:
    bundle = _bundle()
    root = _decode(bundle.receipt_raw[0])
    refs = root["checkpoints"]
    assert isinstance(refs, dict)
    refs["current_checkpoint_id"] = _uuid(888)
    forged = _encode(root)
    assert v2.parse_nano3_recovery_medium_receipt_v2(
        forged
    ).checkpoints.current_checkpoint_id == _uuid(888)
    with pytest.raises(v2.Nano3RecoveryMediumV2Error):
        _verify(
            bundle,
            receipt_record_bytes=(forged, bundle.receipt_raw[1]),
            receipt_signatures=(
                PRIMARY_KEY.sign(forged),
                SECONDARY_KEY.sign(bundle.receipt_raw[1]),
            ),
        )


@pytest.mark.parametrize(
    ("first_acquired_at", "second_acquired_at"),
    (
        (NOW - 71, NOW - 45),
        (NOW - 59, NOW - 45),
        (NOW - 65, NOW - 51),
        (NOW - 65, NOW - 39),
    ),
)
def test_readback_acquisition_must_be_inside_signed_receipt_window(
    first_acquired_at: int,
    second_acquired_at: int,
) -> None:
    bundle = _bundle(
        first_acquired_at=first_acquired_at,
        second_acquired_at=second_acquired_at,
    )
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="chronology"):
        _verify(bundle)


def test_self_consistent_signed_chronology_is_admitted() -> None:
    bundle = _bundle()
    result = _verify(bundle)
    for receipt in bundle.receipts:
        assert (
            receipt.validity.issued_at_utc
            <= receipt.readback.acquired_at_utc
            <= receipt.validity.observed_at_utc
            <= bundle.current.committed_at_utc
        )
    assert result.receipt_sha256s == tuple(
        hashlib.sha256(raw).hexdigest() for raw in bundle.receipt_raw
    )


@pytest.mark.parametrize(
    "changes",
    (
        {"capsule_observed_at": NOW - 89},
        {"predecessor_observed_at": NOW - 69},
        {"first_observed_at": NOW - 49},
        {"current_issued_at": NOW - 41},
    ),
)
def test_fully_signed_causal_chain_splices_fail(changes: Dict[str, object]) -> None:
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="chronology"):
        _verify(_bundle(**changes))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "changes",
    (
        {"predecessor_observed_at": NOW - 81},
        {"current_observed_at": NOW - 31},
    ),
)
def test_checkpoint_commit_must_be_inside_its_signed_observation_window(
    changes: Dict[str, object],
) -> None:
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="chronology"):
        _verify(_bundle(**changes))  # type: ignore[arg-type]


def test_predecessor_and_current_checkpoint_ids_must_be_distinct() -> None:
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="checkpoint IDs"):
        _verify(_bundle(same_checkpoint_id=True))


@pytest.mark.parametrize("delta", (0, -1))
def test_validity_is_strict_half_open_without_expiry_grace(delta: int) -> None:
    bundle = _bundle(receipt_expires_at=NOW + delta)
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="expired"):
        _verify(bundle)


def test_capsule_expiry_is_strict() -> None:
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="expired"):
        _verify(_bundle(capsule_expires_at=NOW))


@pytest.mark.parametrize(
    "bundle",
    (
        _bundle(capsule_observed_at=NOW + 1),
        _bundle(
            current_committed_at=NOW + 2,
            current_issued_at=NOW + 1,
            current_observed_at=NOW + 2,
        ),
    ),
)
def test_strict_half_open_validity_has_no_future_skew_grace(bundle: Bundle) -> None:
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="not yet valid"):
        _verify(bundle)


@pytest.mark.parametrize(
    ("argument", "value"),
    (
        ("capsule_signature", b"x" * 63),
        ("capsule_public_key", b"x" * 31),
        ("predecessor_checkpoint_signature", b"x" * 63),
        ("current_checkpoint_signature", b"x" * 63),
        ("receipt_signatures", (b"x" * 63, b"y" * 64)),
    ),
)
def test_signature_and_key_shapes_fail_closed(argument: str, value: object) -> None:
    with pytest.raises(v2.Nano3RecoveryMediumV2Error):
        _verify(**{argument: value})


def test_invalid_signature_fails() -> None:
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="signature"):
        _verify(capsule_signature=b"x" * 64)


@pytest.mark.parametrize(
    "invalid_public_key",
    (
        b"\x01" + b"\x00" * 31,
        b"\x00" * 32,
        ((1 << 255) - 19).to_bytes(32, "little"),
        (1 | (1 << 255)).to_bytes(32, "little"),
        MIXED_ORDER_POINT,
    ),
)
def test_small_order_and_noncanonical_public_keys_fail_before_crypto(
    invalid_public_key: bytes,
) -> None:
    bundle = _bundle()
    changed = replace(
        bundle.expected,
        capsule_authorization=_authorization_for_public(
            invalid_public_key,
            v2.NANO3_RECOVERY_CAPSULE_ROLE,
            v2.NANO3_RECOVERY_CAPSULE_PURPOSE,
        ),
    )
    with pytest.raises(
        v2.Nano3RecoveryMediumV2Error,
        match="small-order|non-canonical|curve point|prime-order",
    ):
        _verify(
            bundle,
            capsule_signature=b"\x00" * 64,
            capsule_public_key=invalid_public_key,
            expected_bindings=changed,
        )


@pytest.mark.parametrize(
    "invalid_r",
    (
        b"\x01" + b"\x00" * 31,
        b"\x00" * 32,
        MIXED_ORDER_POINT,
        ((1 << 255) - 19).to_bytes(32, "little"),
        (1 | (1 << 255)).to_bytes(32, "little"),
    ),
)
def test_recovery_signature_r_requires_strict_prime_subgroup(invalid_r: bytes) -> None:
    with pytest.raises(
        v2.Nano3RecoveryMediumV2Error,
        match="small-order|non-canonical|curve point|prime-order",
    ):
        _verify(capsule_signature=invalid_r + b"\x00" * 32)


def test_recovery_signature_s_plus_subgroup_order_is_rejected() -> None:
    bundle = _bundle()
    valid = CAPSULE_KEY.sign(bundle.capsule_raw)
    noncanonical_s = int.from_bytes(valid[32:], "little") + ED25519_SUBGROUP_ORDER
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="canonical.*scalar"):
        _verify(
            bundle,
            capsule_signature=valid[:32] + noncanonical_s.to_bytes(32, "little"),
        )


def test_backend_small_order_forgery_is_rejected_end_to_end() -> None:
    bundle = _bundle()
    forged_public_key = b"\x01" + b"\x00" * 31
    forged_key_id = "ed25519-sha256:" + hashlib.sha256(forged_public_key).hexdigest()
    forged_capsule = replace(
        bundle.capsule,
        signer=replace(bundle.capsule.signer, key_id=forged_key_id),
    )
    forged_capsule_raw = v2.build_nano3_recovery_capsule_v2(capsule=forged_capsule)
    forged_capsule_sha = hashlib.sha256(forged_capsule_raw).hexdigest()
    forged_receipts = tuple(
        replace(receipt, capsule_sha256=forged_capsule_sha) for receipt in bundle.receipts
    )
    forged_receipt_raw = tuple(
        v2.build_nano3_recovery_medium_receipt_v2(receipt=receipt) for receipt in forged_receipts
    )
    forged_receipt_hashes = tuple(hashlib.sha256(raw).hexdigest() for raw in forged_receipt_raw)
    forged_current = replace(bundle.current, receipt_sha256s=forged_receipt_hashes)
    forged_current_raw = v2.build_nano3_recovery_current_checkpoint_v2(checkpoint=forged_current)
    forged_expected = replace(
        bundle.expected,
        capsule=forged_capsule,
        capsule_authorization=_authorization_for_public(
            forged_public_key,
            v2.NANO3_RECOVERY_CAPSULE_ROLE,
            v2.NANO3_RECOVERY_CAPSULE_PURPOSE,
        ),
        current_checkpoint=forged_current,
        receipts=forged_receipts,
    )
    universal_forgery = forged_public_key + b"\x00" * 32
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="small-order"):
        _verify(
            bundle,
            capsule_record_bytes=forged_capsule_raw,
            capsule_signature=universal_forgery,
            capsule_public_key=forged_public_key,
            current_checkpoint_record_bytes=forged_current_raw,
            current_checkpoint_signature=CHECKPOINT_KEY.sign(forged_current_raw),
            receipt_record_bytes=forged_receipt_raw,
            receipt_signatures=(
                PRIMARY_KEY.sign(forged_receipt_raw[0]),
                SECONDARY_KEY.sign(forged_receipt_raw[1]),
            ),
            expected_bindings=forged_expected,
        )


def test_checkpoint_authority_must_be_one_exact_key() -> None:
    bundle = _bundle()
    with pytest.raises(v2.Nano3RecoveryMediumV2Error):
        _verify(bundle, current_checkpoint_public_key=_public(PRIMARY_KEY))


def test_role_keys_must_be_independently_pinned_and_separated() -> None:
    bundle = _bundle()
    changed = replace(
        bundle.expected,
        receipt_authorizations=(
            bundle.expected.receipt_authorizations[0],
            bundle.expected.receipt_authorizations[0],
        ),
    )
    with pytest.raises(v2.Nano3RecoveryMediumV2Error):
        _verify(bundle, expected_bindings=changed, receipt_public_keys=(_public(PRIMARY_KEY),) * 2)


def test_wrong_role_authorization_fails_before_crypto() -> None:
    bundle = _bundle()
    changed = replace(
        bundle.expected,
        capsule_authorization=replace(
            bundle.expected.capsule_authorization,
            role=v2.NANO3_RECOVERY_CHECKPOINT_ROLE,
        ),
    )
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="role/purpose"):
        _verify(bundle, expected_bindings=changed)


def test_independent_expected_binding_mismatch_fails() -> None:
    bundle = _bundle()
    changed_capsule = replace(
        bundle.expected.capsule,
        release=replace(bundle.expected.capsule.release, image_sha256=_sha("other-image")),
    )
    changed = replace(bundle.expected, capsule=changed_capsule)
    with pytest.raises(v2.Nano3RecoveryMediumV2Error, match="independent expected"):
        _verify(bundle, expected_bindings=changed)


def test_all_raw_records_parse_before_crypto(monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = _bundle()

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("cryptography reached before malformed late evidence")

    monkeypatch.setattr(v2.Ed25519PublicKey, "from_public_bytes", forbidden)
    with pytest.raises(v2.Nano3RecoveryMediumV2Error):
        _verify(bundle, receipt_record_bytes=(bundle.receipt_raw[0], b"{}\n"))


def test_builders_are_deterministic_and_detached() -> None:
    first = _bundle()
    second = _bundle()
    assert first.capsule_raw == second.capsule_raw
    assert first.predecessor_raw == second.predecessor_raw
    assert first.current_raw == second.current_raw
    assert first.receipt_raw == second.receipt_raw
    for raw in (first.capsule_raw, first.predecessor_raw, first.current_raw, *first.receipt_raw):
        assert "signature" not in _decode(raw)


def test_source_has_no_io_key_generation_or_whole_medium_claims() -> None:
    source = Path(v2.__file__).read_text(encoding="utf-8")
    for forbidden in (
        "open(",
        "requests",
        "socket",
        "subprocess",
        "usb",
        "generate_private_key",
        "whole-medium",
        "full-readback",
    ):
        assert forbidden not in source
