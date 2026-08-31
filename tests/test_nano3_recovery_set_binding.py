# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for the pure Nano 3 recovery-set binding."""

from __future__ import annotations

import hashlib
import itertools
import json
import struct
import zlib
from dataclasses import fields, replace
from typing import Optional, Union

import pytest

from dcent_toolbox.core import nano3_recovery_payload as recovery_payload
from dcent_toolbox.core import nano3_recovery_set_binding as rsb
from dcent_toolbox.core.kdimg import KdimgPartSpec, build_kdimg


_NOW = 2_000_000_100
_PREFIX_SIZE = 36 * 1024
_JOURNAL_SIZE = 4096
_PREDECESSOR_COUNTER = 420


def _sha(label: Union[str, bytes]) -> str:
    value = label.encode("ascii") if isinstance(label, str) else label
    return hashlib.sha256(value).hexdigest()


def _uuid(number: int) -> str:
    return f"00000000-0000-4000-8000-{number:012d}"


_CAPSULE_SHA256 = _sha("recovery-capsule")


def _ubi_crc(data: bytes) -> int:
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _ubi_ec_header(*, image_sequence: int) -> bytes:
    header = bytearray(64)
    header[:4] = b"UBI#"
    header[4] = 1
    struct.pack_into(">I", header, 16, recovery_payload.NANO3_ROOTFS_UBI_VID_HEADER_OFFSET)
    struct.pack_into(">I", header, 20, recovery_payload.NANO3_ROOTFS_UBI_DATA_OFFSET)
    struct.pack_into(">I", header, 24, image_sequence)
    struct.pack_into(">I", header, 60, _ubi_crc(header[:60]))
    return bytes(header)


def _ubi_vid_header(*, volume_id: int, logical_number: int, compatibility: int = 0) -> bytes:
    header = bytearray(64)
    header[:4] = b"UBI!"
    header[4] = 1
    header[5] = 1
    header[7] = compatibility
    struct.pack_into(">I", header, 8, volume_id)
    struct.pack_into(">I", header, 12, logical_number)
    struct.pack_into(">Q", header, 40, logical_number + 1)
    struct.pack_into(">I", header, 60, _ubi_crc(header[:60]))
    return bytes(header)


def _ubi_volume_table(volume_name: str) -> bytes:
    record_size = 172
    table = bytearray(record_size * 128)
    name = volume_name.encode("ascii")
    for volume_id in range(128):
        start = volume_id * record_size
        record = bytearray(record_size)
        if volume_id == 0:
            struct.pack_into(">I", record, 0, recovery_payload.NANO3_ROOTFS_UBI_RESERVED_PEBS)
            struct.pack_into(">I", record, 4, 1)
            record[12] = 1
            struct.pack_into(">H", record, 14, len(name))
            record[16 : 16 + len(name)] = name
            record[144] = 1
        struct.pack_into(">I", record, 168, _ubi_crc(record[:168]))
        table[start : start + record_size] = record
    return bytes(table)


def _valid_rootfs_slot(partition_name: str) -> bytes:
    slot_size = dict((name, size) for name, _, size in recovery_payload.NANO3_ROOTFS_SLOTS)[
        partition_name
    ]
    image = bytearray(b"\xff" * slot_size)
    sequence = 100 if partition_name == "rootfs_1" else 200
    table = _ubi_volume_table(recovery_payload.NANO3_ROOTFS_UBI_VOLUME_NAMES[partition_name])
    payload = b"\x31\x18\x10\x06synthetic-nano3-ubifs"
    for peb_index in range(recovery_payload.NANO3_ROOTFS_UBI_POPULATED_PEB_COUNT):
        base = peb_index * recovery_payload.NANO3_ROOTFS_ERASE_BYTES
        image[base : base + 64] = _ubi_ec_header(image_sequence=sequence)
        if peb_index < 2:
            vid = _ubi_vid_header(
                volume_id=0x7FFFEFFF,
                logical_number=peb_index,
                compatibility=5,
            )
            data_offset = base + recovery_payload.NANO3_ROOTFS_UBI_DATA_OFFSET
            image[data_offset : data_offset + len(table)] = table
        else:
            vid = _ubi_vid_header(volume_id=0, logical_number=peb_index - 2)
            data_offset = base + recovery_payload.NANO3_ROOTFS_UBI_DATA_OFFSET
            image[data_offset : data_offset + len(payload)] = payload
        vid_offset = base + recovery_payload.NANO3_ROOTFS_UBI_VID_HEADER_OFFSET
        image[vid_offset : vid_offset + 64] = vid
    return bytes(image)


_PAYLOAD = rsb.Nano3RecoverySetPayloadBinding(
    format=rsb.NANO3_RECOVERY_SET_PAYLOAD_FORMAT,
    profile=rsb.NANO3_RECOVERY_SET_PAYLOAD_PROFILE,
    index_schema=rsb.NANO3_RECOVERY_SET_PAYLOAD_INDEX_SCHEMA,
    immutable_prefix_sha256=_sha("immutable-prefix"),
    immutable_prefix_size_bytes=_PREFIX_SIZE,
    receipt_journal_offset=_PREFIX_SIZE,
    receipt_journal_size_bytes=_JOURNAL_SIZE,
)

_CAMPAIGN = rsb.Nano3RecoverySetCampaign(
    campaign_id=_uuid(1),
    fixture_asset_id="fixture-nano3-recovery-01",
    fixture_key_id="ed25519-sha256:" + _sha("fixture-public-key"),
    host_challenge=_sha("host-challenge"),
    counter_domain="nano3-recovery-copy-counter-v1",
)

_CHECKPOINT = rsb.Nano3RecoverySetCounterCheckpoint(
    checkpoint_id=_uuid(2),
    checkpoint_sha256=_sha("durable-checkpoint"),
    campaign_id=_CAMPAIGN.campaign_id,
    fixture_asset_id=_CAMPAIGN.fixture_asset_id,
    fixture_key_id=_CAMPAIGN.fixture_key_id,
    host_challenge=_CAMPAIGN.host_challenge,
    counter_domain=_CAMPAIGN.counter_domain,
    fixture_counter=_PREDECESSOR_COUNTER,
)

_CURRENT_CHECKPOINT = rsb.Nano3RecoverySetCounterCheckpoint(
    checkpoint_id=_uuid(3),
    checkpoint_sha256=_sha("durable-current-checkpoint"),
    campaign_id=_CAMPAIGN.campaign_id,
    fixture_asset_id=_CAMPAIGN.fixture_asset_id,
    fixture_key_id=_CAMPAIGN.fixture_key_id,
    host_challenge=_CAMPAIGN.host_challenge,
    counter_domain=_CAMPAIGN.counter_domain,
    fixture_counter=_PREDECESSOR_COUNTER + 3,
)


def _policy(
    *,
    minimum: int = 2,
    payload: rsb.Nano3RecoverySetPayloadBinding = _PAYLOAD,
) -> rsb.Nano3RecoverySetCapsulePolicyBinding:
    return rsb.build_nano3_recovery_capsule_policy_binding(
        rsb.Nano3RecoverySetCapsulePolicyFields(
            independence_class=rsb.NANO3_RECOVERY_SET_INDEPENDENCE_CLASS,
            minimum_verified_copies=minimum,
            medium_image_size_bytes=payload.immutable_prefix_size_bytes,
            medium_image_sha256=payload.immutable_prefix_sha256,
            manual_brom_recovery_required=True,
            automatic_rollback_proven=False,
        )
    )


def _receipt(
    index: int,
    *,
    payload: rsb.Nano3RecoverySetPayloadBinding = _PAYLOAD,
    campaign: rsb.Nano3RecoverySetCampaign = _CAMPAIGN,
    capsule_sha256: str = _CAPSULE_SHA256,
) -> rsb.Nano3RecoverySetReceiptReference:
    return rsb.Nano3RecoverySetReceiptReference(
        receipt_id=_uuid(100 + index),
        receipt_sha256=_sha(f"receipt-{index}"),
        capsule_sha256=capsule_sha256,
        bytes_read_back=payload.immutable_prefix_size_bytes,
        readback_sha256=payload.immutable_prefix_sha256,
        campaign_id=campaign.campaign_id,
        medium_asset_id=f"recovery-medium-{index}",
        medium_hardware_identity_digest=_sha(f"medium-hardware-{index}"),
        session_id=_uuid(200 + index),
        fixture_asset_id=campaign.fixture_asset_id,
        host_challenge=campaign.host_challenge,
        counter_domain=campaign.counter_domain,
        fixture_counter=_PREDECESSOR_COUNTER + 1 + index,
        fixture_key_id=campaign.fixture_key_id,
        issued_at_utc=_NOW - 40 + index,
        verified_at_utc=_NOW - 30 + index,
        expires_at_utc=_NOW + 120 + index,
    )


def _expected(
    *,
    receipts: Optional[tuple[rsb.Nano3RecoverySetReceiptReference, ...]] = None,
    minimum: int = 2,
    payload: rsb.Nano3RecoverySetPayloadBinding = _PAYLOAD,
    capsule_policy: Optional[rsb.Nano3RecoverySetCapsulePolicyBinding] = None,
    campaign: rsb.Nano3RecoverySetCampaign = _CAMPAIGN,
    checkpoint: Optional[rsb.Nano3RecoverySetCounterCheckpoint] = None,
    current_checkpoint: Optional[rsb.Nano3RecoverySetCounterCheckpoint] = None,
    capsule_sha256: Optional[str] = None,
) -> rsb.Nano3RecoverySetExpectedBindings:
    actual_capsule_sha256 = capsule_sha256 or _CAPSULE_SHA256
    actual_receipts = (
        receipts
        if receipts is not None
        else tuple(
            _receipt(
                i,
                payload=payload,
                campaign=campaign,
                capsule_sha256=actual_capsule_sha256,
            )
            for i in range(3)
        )
    )
    actual_checkpoint = checkpoint or replace(
        _CHECKPOINT,
        campaign_id=campaign.campaign_id,
        fixture_asset_id=campaign.fixture_asset_id,
        fixture_key_id=campaign.fixture_key_id,
        host_challenge=campaign.host_challenge,
        counter_domain=campaign.counter_domain,
    )
    actual_current_checkpoint = current_checkpoint or replace(
        _CURRENT_CHECKPOINT,
        campaign_id=campaign.campaign_id,
        fixture_asset_id=campaign.fixture_asset_id,
        fixture_key_id=campaign.fixture_key_id,
        host_challenge=campaign.host_challenge,
        counter_domain=campaign.counter_domain,
        fixture_counter=actual_receipts[-1].fixture_counter,
    )
    return rsb.Nano3RecoverySetExpectedBindings(
        capsule_sha256=actual_capsule_sha256,
        capsule_policy=capsule_policy or _policy(minimum=minimum, payload=payload),
        payload=payload,
        minimum_required_copies=minimum,
        campaign=campaign,
        predecessor_checkpoint=actual_checkpoint,
        current_checkpoint=actual_current_checkpoint,
        receipts=actual_receipts,
    )


def _build(
    expected: Optional[rsb.Nano3RecoverySetExpectedBindings] = None,
) -> bytes:
    return rsb.build_nano3_recovery_set_binding(expected_bindings=expected or _expected())


def _structural_verify(
    record: bytes,
    expected: rsb.Nano3RecoverySetExpectedBindings,
    *,
    now: int = _NOW,
    checkpoint: Optional[rsb.Nano3RecoverySetCounterCheckpoint] = None,
) -> rsb.Nano3RecoverySetBindingFacts:
    return rsb.verify_nano3_recovery_set_binding(
        record_bytes=record,
        expected_bindings=expected,
        verification_mode=rsb.NANO3_RECOVERY_SET_MODE_CALLER_ASSERTED_CURRENT_STRUCTURAL,
        verification_time_utc=now,
        independent_current_checkpoint=checkpoint or expected.current_checkpoint,
    )


def _object(record: bytes) -> dict[str, object]:
    value = json.loads(record)
    assert isinstance(value, dict)
    return value


def _encode(value: dict[str, object]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def _timed_receipts(
    *, issued: int, verified: int, expires: int
) -> tuple[rsb.Nano3RecoverySetReceiptReference, ...]:
    return tuple(
        replace(
            _receipt(index),
            issued_at_utc=issued,
            verified_at_utc=verified,
            expires_at_utc=expires,
        )
        for index in range(3)
    )


def _real_payload_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> rsb.Nano3RecoverySetPayloadBinding:
    loader = b"pinned-recovery-set-integration-loader"
    monkeypatch.setattr(
        recovery_payload,
        "TRUSTED_READ_LBA_LOADER_SHA256",
        _sha(loader),
    )
    rootfs_a = _valid_rootfs_slot("rootfs_1")
    rootfs_b = _valid_rootfs_slot("rootfs_2")
    public_keys = (
        bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
        bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
    )
    rollback = build_kdimg(
        (
            KdimgPartSpec(
                "rootfs_1",
                rootfs_a,
                recovery_payload.NANO3_ROOTFS_SLOTS[0][1],
                recovery_payload.NANO3_ROOTFS_SLOTS[0][2],
                recovery_payload.NANO3_ROOTFS_ERASE_BYTES,
            ),
            KdimgPartSpec(
                "rootfs_2",
                rootfs_b,
                recovery_payload.NANO3_ROOTFS_SLOTS[1][1],
                recovery_payload.NANO3_ROOTFS_SLOTS[1][2],
                recovery_payload.NANO3_ROOTFS_ERASE_BYTES,
            ),
        ),
        image_info="stock Nano3 rootfs rollback",
        chip_info="k230",
        board_info="stock nano3",
    ).data
    inputs = (
        recovery_payload.Nano3RecoveryPayloadInput(
            "rollback", "stock-nano3-rootfs-rollback.kdimg", rollback
        ),
        recovery_payload.Nano3RecoveryPayloadInput("loader", "read-lba.bin", loader),
        recovery_payload.Nano3RecoveryPayloadInput(
            "recovery-tool", "dcent-nano3-recovery.exe", b"reviewed-tool"
        ),
        recovery_payload.Nano3RecoveryPayloadInput(
            "instructions", "RECOVER.txt", b"Follow reviewed recovery instructions.\r\n"
        ),
        recovery_payload.Nano3RecoveryPayloadInput(
            "release-public-key", "release.ed25519.pub", public_keys[0]
        ),
        recovery_payload.Nano3RecoveryPayloadInput(
            "safety-public-key", "safety.ed25519.pub", public_keys[1]
        ),
        recovery_payload.Nano3RecoveryPayloadInput(
            "fixture-public-key", "fixture.ed25519.pub", public_keys[2]
        ),
    )
    manifest_sha256 = _sha("signed-release-manifest")
    artifacts = tuple(
        recovery_payload.Nano3RecoveryArtifactExpectedBindings(
            role=item.role,
            filename=item.filename,
            sha256=_sha(item.data),
            size_bytes=len(item.data),
            provenance_label=f"record-label:{item.role}",
            provenance_record_sha256=(
                manifest_sha256 if item.role == "rollback" else _sha(f"{item.role}-provenance")
            ),
        )
        for item in inputs
    )
    by_role = {item.role: item for item in inputs}
    authorities = tuple(
        recovery_payload.Nano3RecoveryAuthorityExpectedBindings(
            role=role,
            algorithm="ed25519",
            key_id="ed25519-sha256:" + _sha(by_role[role].data),
            designated_public_key_bytes=by_role[role].data,
            designated_public_key_sha256=_sha(by_role[role].data),
        )
        for role in recovery_payload.NANO3_RECOVERY_AUTHORITY_ROLE_ORDER
    )
    expected = recovery_payload.Nano3RecoveryPayloadExpectedBindings(
        payload_profile_revision=recovery_payload.NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION,
        artifacts=artifacts,
        rollback=recovery_payload.Nano3RecoveryRollbackExpectedBindings(
            chip_info="k230",
            board_info="stock nano3",
            image_info="stock Nano3 rootfs rollback",
            model_profile_revision=recovery_payload.NANO3_ROLLBACK_MODEL_PROFILE_REVISION,
            donor_revision="heater-nano3-user-owned-donor-v1",
            donor_sha256=_sha("independently-held-donor"),
            release_manifest_sha256=manifest_sha256,
            rootfs_1_content_size_bytes=len(rootfs_a),
            rootfs_1_content_sha256=_sha(rootfs_a),
            rootfs_2_content_size_bytes=len(rootfs_b),
            rootfs_2_content_sha256=_sha(rootfs_b),
        ),
        authorities=authorities,
    )
    built = recovery_payload.build_nano3_recovery_payload(
        inputs,
        expected_bindings=expected,
        receipt_journal_size_bytes=recovery_payload.NANO3_RECOVERY_RECEIPT_JOURNAL_MIN_BYTES,
    )
    inspected = recovery_payload.inspect_nano3_recovery_payload(
        built.immutable_payload_prefix_bytes + built.blank_receipt_journal_bytes,
        expected_bindings=expected,
        expected_immutable_payload_prefix_size_bytes=(built.immutable_payload_prefix_size_bytes),
        expected_immutable_payload_prefix_sha256=(built.immutable_payload_prefix_sha256),
    )
    return rsb.Nano3RecoverySetPayloadBinding(
        format=rsb.NANO3_RECOVERY_SET_PAYLOAD_FORMAT,
        profile=recovery_payload.NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION,
        index_schema=recovery_payload.NANO3_RECOVERY_PAYLOAD_INDEX_SCHEMA,
        immutable_prefix_sha256=inspected.immutable_payload_prefix_sha256,
        immutable_prefix_size_bytes=inspected.immutable_payload_prefix_size_bytes,
        receipt_journal_offset=inspected.receipt_journal_offset,
        receipt_journal_size_bytes=inspected.receipt_journal_size_bytes,
    )


def test_build_parse_and_caller_asserted_structural_verify_round_trip() -> None:
    expected = _expected()
    record = _build(expected)
    parsed = rsb.parse_nano3_recovery_set_binding(record)
    facts = _structural_verify(record, expected)

    assert parsed.capsule_sha256 == expected.capsule_sha256
    assert parsed.payload == _PAYLOAD
    assert parsed.campaign == _CAMPAIGN
    assert parsed.predecessor_checkpoint == _CHECKPOINT
    assert parsed.current_checkpoint == _CURRENT_CHECKPOINT
    assert parsed.redundancy.receipt_reference_count == 3
    assert facts.binding == parsed
    assert facts.verification_mode == rsb.NANO3_RECOVERY_SET_MODE_CALLER_ASSERTED_CURRENT_STRUCTURAL
    assert facts.verification_time_utc == _NOW
    assert facts.first_fixture_counter == _PREDECESSOR_COUNTER + 1
    assert facts.last_fixture_counter == _PREDECESSOR_COUNTER + 3


def test_real_recovery_payload_build_inspect_summary_is_byte_compatible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = _real_payload_summary(monkeypatch)
    assert payload.profile == recovery_payload.NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION
    assert payload.index_schema == recovery_payload.NANO3_RECOVERY_PAYLOAD_INDEX_SCHEMA
    assert (
        rsb.NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES
        == recovery_payload.NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE
    )
    assert (
        rsb.NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES
        == recovery_payload.NANO3_RECOVERY_PAYLOAD_MAX_PREFIX_BYTES
    )
    assert payload.immutable_prefix_size_bytes < 128 * 1024 * 1024

    expected = _expected(payload=payload)
    record = _build(expected)
    facts = _structural_verify(record, expected)
    assert facts.binding.payload == payload
    assert facts.receipt_signatures_verified is False


def test_build_and_hashes_are_deterministic_and_domain_separated() -> None:
    expected = _expected()
    first = _build(expected)
    second = _build(expected)

    assert first == second
    assert (
        rsb.nano3_recovery_set_binding_sha256(first)
        == hashlib.sha256(
            (rsb.NANO3_RECOVERY_SET_BINDING_DOMAIN + "\x00").encode("ascii") + first
        ).hexdigest()
    )
    assert rsb.nano3_recovery_set_binding_sha256(first) != hashlib.sha256(first).hexdigest()


def test_capsule_policy_digest_is_exact_and_domain_separated() -> None:
    policy = _policy()
    mapping = {
        "independence_class": policy.fields.independence_class,
        "minimum_verified_copies": policy.fields.minimum_verified_copies,
        "medium_image_size_bytes": policy.fields.medium_image_size_bytes,
        "medium_image_sha256": policy.fields.medium_image_sha256,
        "manual_brom_recovery_required": True,
        "automatic_rollback_proven": False,
    }
    raw = rsb.canonical_nano3_recovery_set_binding_bytes(mapping)
    expected = hashlib.sha256(
        (rsb.NANO3_RECOVERY_SET_CAPSULE_POLICY_DIGEST_DOMAIN + "\x00").encode("ascii") + raw
    ).hexdigest()

    assert policy.policy_sha256 == expected
    assert policy.policy_sha256 != hashlib.sha256(raw).hexdigest()
    changed = replace(policy.fields, minimum_verified_copies=3)
    assert rsb.nano3_recovery_capsule_policy_sha256(changed) != policy.policy_sha256


def test_returned_facts_are_explicitly_non_authorizing() -> None:
    expected = _expected()
    facts = _structural_verify(_build(expected), expected)
    boolean_fields = {
        item.name: getattr(facts, item.name)
        for item in fields(facts)
        if isinstance(getattr(facts, item.name), bool)
    }

    assert boolean_fields
    assert set(boolean_fields.values()) == {False}
    assert facts.device_contact == "none"
    with pytest.raises((TypeError, ValueError)):
        replace(facts, authorizes_mutation=True)


def test_historical_mode_is_explicitly_non_live() -> None:
    expected = _expected()
    facts = rsb.verify_nano3_recovery_set_binding(
        record_bytes=_build(expected),
        expected_bindings=expected,
        verification_mode=rsb.NANO3_RECOVERY_SET_MODE_HISTORICAL,
    )

    assert facts.verification_mode == rsb.NANO3_RECOVERY_SET_MODE_HISTORICAL
    assert facts.verification_time_utc is None
    assert facts.trusted_time_proven is False
    assert facts.checkpoint_persistence_proven is False


@pytest.mark.parametrize(
    ("time_value", "checkpoint"),
    [(_NOW, None), (None, _CHECKPOINT), (_NOW, _CHECKPOINT)],
)
def test_historical_mode_rejects_current_structural_inputs(
    time_value: Optional[int],
    checkpoint: Optional[rsb.Nano3RecoverySetCounterCheckpoint],
) -> None:
    expected = _expected()
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="accepts no current structural"):
        rsb.verify_nano3_recovery_set_binding(
            record_bytes=_build(expected),
            expected_bindings=expected,
            verification_mode=rsb.NANO3_RECOVERY_SET_MODE_HISTORICAL,
            verification_time_utc=time_value,
            independent_current_checkpoint=checkpoint,
        )


def test_caller_asserted_structural_mode_requires_time_and_current_checkpoint() -> None:
    expected = _expected()
    record = _build(expected)
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="verification_time"):
        rsb.verify_nano3_recovery_set_binding(
            record_bytes=record,
            expected_bindings=expected,
            verification_mode=rsb.NANO3_RECOVERY_SET_MODE_CALLER_ASSERTED_CURRENT_STRUCTURAL,
            independent_current_checkpoint=_CURRENT_CHECKPOINT,
        )
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="current checkpoint"):
        rsb.verify_nano3_recovery_set_binding(
            record_bytes=record,
            expected_bindings=expected,
            verification_mode=rsb.NANO3_RECOVERY_SET_MODE_CALLER_ASSERTED_CURRENT_STRUCTURAL,
            verification_time_utc=_NOW,
        )
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="not admitted"):
        rsb.verify_nano3_recovery_set_binding(
            record_bytes=record,
            expected_bindings=expected,
            verification_mode="live-ish",
        )
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="not admitted"):
        rsb.verify_nano3_recovery_set_binding(
            record_bytes=record,
            expected_bindings=expected,
            verification_mode="live-current-checkpoint",
        )
    assert not hasattr(rsb, "NANO3_RECOVERY_SET_MODE_LIVE")


@pytest.mark.parametrize(
    "checkpoint",
    [
        replace(_CURRENT_CHECKPOINT, checkpoint_id=_uuid(9)),
        replace(_CURRENT_CHECKPOINT, checkpoint_sha256=_sha("stale-checkpoint")),
        replace(
            _CURRENT_CHECKPOINT,
            fixture_counter=_CURRENT_CHECKPOINT.fixture_counter + 1,
        ),
        replace(_CURRENT_CHECKPOINT, counter_domain="other-counter-domain"),
    ],
)
def test_caller_asserted_structural_mode_rejects_stale_or_swapped_checkpoint(
    checkpoint: rsb.Nano3RecoverySetCounterCheckpoint,
) -> None:
    expected = _expected()
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="does not match|campaign bindings"):
        _structural_verify(_build(expected), expected, checkpoint=checkpoint)


def test_stale_checkpoint_record_is_only_admitted_in_explicit_historical_mode() -> None:
    stale_checkpoint = replace(
        _CHECKPOINT,
        checkpoint_id=_uuid(8),
        checkpoint_sha256=_sha("historical-checkpoint"),
        fixture_counter=_PREDECESSOR_COUNTER - 10,
    )
    stale_receipts = tuple(
        replace(_receipt(index), fixture_counter=_PREDECESSOR_COUNTER - 9 + index)
        for index in range(3)
    )
    stale_current = rsb.Nano3RecoverySetCounterCheckpoint(
        checkpoint_id=_uuid(88),
        checkpoint_sha256=_sha("historical-current-checkpoint"),
        campaign_id=_CAMPAIGN.campaign_id,
        fixture_asset_id=_CAMPAIGN.fixture_asset_id,
        fixture_key_id=_CAMPAIGN.fixture_key_id,
        host_challenge=_CAMPAIGN.host_challenge,
        counter_domain=_CAMPAIGN.counter_domain,
        fixture_counter=stale_receipts[-1].fixture_counter,
    )
    expected = _expected(
        receipts=stale_receipts,
        checkpoint=stale_checkpoint,
        current_checkpoint=stale_current,
    )
    record = _build(expected)

    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="does not match"):
        _structural_verify(record, expected, checkpoint=_CURRENT_CHECKPOINT)
    facts = rsb.verify_nano3_recovery_set_binding(
        record_bytes=record,
        expected_bindings=expected,
        verification_mode=rsb.NANO3_RECOVERY_SET_MODE_HISTORICAL,
    )
    assert facts.verification_mode == rsb.NANO3_RECOVERY_SET_MODE_HISTORICAL


@pytest.mark.parametrize(
    ("issued", "verified", "expires", "should_pass", "message"),
    [
        (_NOW + 5, _NOW + 5, _NOW + 100, True, ""),
        (_NOW + 6, _NOW + 6, _NOW + 100, False, "future"),
        (_NOW - 100, _NOW - 50, _NOW - 5, True, ""),
        (_NOW - 100, _NOW - 50, _NOW - 6, False, "expired"),
        (_NOW - 300, _NOW - 300, _NOW, True, ""),
        (_NOW - 301, _NOW - 301, _NOW - 1, False, "maximum age"),
    ],
)
def test_structural_freshness_has_fixed_skew_age_and_expiry_boundaries(
    issued: int,
    verified: int,
    expires: int,
    should_pass: bool,
    message: str,
) -> None:
    receipts = _timed_receipts(issued=issued, verified=verified, expires=expires)
    expected = _expected(receipts=receipts)
    record = _build(expected)

    if should_pass:
        _structural_verify(record, expected)
    else:
        with pytest.raises(rsb.Nano3RecoverySetBindingError, match=message):
            _structural_verify(record, expected)


@pytest.mark.parametrize(
    "receipt",
    [
        replace(_receipt(0), issued_at_utc=_NOW, verified_at_utc=_NOW - 1),
        replace(_receipt(0), expires_at_utc=_receipt(0).verified_at_utc),
        replace(
            _receipt(0),
            issued_at_utc=_NOW - 301,
            verified_at_utc=_NOW - 300,
            expires_at_utc=_NOW,
        ),
    ],
)
def test_intrinsic_receipt_chronology_and_ttl_fail_closed(
    receipt: rsb.Nano3RecoverySetReceiptReference,
) -> None:
    receipts = (receipt, _receipt(1), _receipt(2))
    with pytest.raises(rsb.Nano3RecoverySetBindingError):
        _build(_expected(receipts=receipts))


def test_receipt_timestamps_must_be_monotonic_in_counter_order() -> None:
    receipts = (
        _receipt(0),
        replace(
            _receipt(1),
            issued_at_utc=_receipt(0).issued_at_utc - 1,
            verified_at_utc=_receipt(0).verified_at_utc - 1,
            expires_at_utc=_receipt(0).expires_at_utc - 1,
        ),
        _receipt(2),
    )
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="monotonic"):
        _build(_expected(receipts=receipts))


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("campaign_id", _uuid(99)),
        ("fixture_asset_id", "fixture-nano3-recovery-02"),
        ("fixture_key_id", "ed25519-sha256:" + _sha("other-key")),
        ("host_challenge", _sha("other-challenge")),
        ("counter_domain", "other-counter-domain"),
    ],
)
def test_every_receipt_must_share_exact_campaign_facts(field_name: str, value: object) -> None:
    receipts = list(_expected().receipts)
    receipts[1] = replace(receipts[1], **{field_name: value})
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="campaign bindings"):
        _build(_expected(receipts=tuple(receipts)))


@pytest.mark.parametrize(
    ("field_name", "value", "message"),
    [
        ("capsule_sha256", _sha("other-capsule"), "exact recovery capsule"),
        ("bytes_read_back", _PREFIX_SIZE + 4096, "payload-prefix readback"),
        ("readback_sha256", _sha("other-prefix-readback"), "payload-prefix readback"),
    ],
)
def test_every_receipt_cross_pins_capsule_and_exact_prefix_readback(
    field_name: str, value: object, message: str
) -> None:
    receipts = list(_expected().receipts)
    receipts[1] = replace(receipts[1], **{field_name: value})
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match=message):
        _build(_expected(receipts=tuple(receipts)))


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("campaign_id", _uuid(999)),
        ("fixture_asset_id", "other-fixture"),
        ("fixture_key_id", "ed25519-sha256:" + _sha("other-fixture-key")),
        ("host_challenge", _sha("other-checkpoint-challenge")),
        ("counter_domain", "other-counter-domain"),
    ],
)
def test_checkpoint_and_campaign_must_share_exact_facts(field_name: str, value: object) -> None:
    checkpoint = replace(_CHECKPOINT, **{field_name: value})
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="campaign bindings"):
        _build(_expected(checkpoint=checkpoint))


def test_current_checkpoint_must_bind_final_counter_and_new_identity() -> None:
    for current in (
        replace(
            _CURRENT_CHECKPOINT,
            fixture_counter=_CURRENT_CHECKPOINT.fixture_counter - 1,
        ),
        replace(_CURRENT_CHECKPOINT, checkpoint_id=_CHECKPOINT.checkpoint_id),
        replace(
            _CURRENT_CHECKPOINT,
            checkpoint_sha256=_CHECKPOINT.checkpoint_sha256,
        ),
        replace(_CURRENT_CHECKPOINT, campaign_id=_uuid(998)),
        replace(_CURRENT_CHECKPOINT, fixture_asset_id="other-fixture"),
        replace(
            _CURRENT_CHECKPOINT,
            fixture_key_id="ed25519-sha256:" + _sha("other-current-key"),
        ),
        replace(_CURRENT_CHECKPOINT, host_challenge=_sha("other-current-challenge")),
        replace(_CURRENT_CHECKPOINT, counter_domain="other-counter-domain"),
    ):
        with pytest.raises(rsb.Nano3RecoverySetBindingError):
            _build(_expected(current_checkpoint=current))


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("format", "dcent.nano3.recovery-payload.v2"),
        ("profile", "whole-image-v1"),
        ("index_schema", "dcent.nano3.recovery-payload-index.v2"),
    ],
)
def test_payload_format_profile_and_schema_are_exact(field_name: str, value: str) -> None:
    payload = replace(_PAYLOAD, **{field_name: value})
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="format/profile"):
        _build(_expected(payload=payload))


@pytest.mark.parametrize(
    "payload",
    [
        replace(_PAYLOAD, receipt_journal_offset=_PREFIX_SIZE + 4096),
        replace(_PAYLOAD, immutable_prefix_size_bytes=_PREFIX_SIZE + 1),
        replace(_PAYLOAD, receipt_journal_size_bytes=_JOURNAL_SIZE + 1),
        replace(_PAYLOAD, receipt_journal_size_bytes=0),
        replace(
            _PAYLOAD,
            receipt_journal_size_bytes=rsb.NANO3_RECOVERY_SET_JOURNAL_MAX_BYTES + 4096,
        ),
    ],
)
def test_payload_layout_must_be_exact_aligned_and_bounded(
    payload: rsb.Nano3RecoverySetPayloadBinding,
) -> None:
    with pytest.raises(rsb.Nano3RecoverySetBindingError):
        _build(_expected(payload=payload))


def test_payload_and_policy_are_independently_cross_pinned() -> None:
    other_payload = replace(_PAYLOAD, immutable_prefix_sha256=_sha("other-immutable-prefix"))
    other_expected = _expected(payload=other_payload)
    record = _build(other_expected)

    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="independent expected"):
        _structural_verify(record, _expected())


@pytest.mark.parametrize(
    "policy",
    [
        replace(_policy(), policy_sha256=_sha("forged-policy-digest")),
        replace(
            _policy().fields,
            minimum_verified_copies=3,
        ),
        replace(
            _policy().fields,
            medium_image_sha256=_sha("wrong-medium"),
        ),
        replace(
            _policy().fields,
            medium_image_size_bytes=_PREFIX_SIZE + 4096,
        ),
        replace(_policy().fields, independence_class="same-host-disk-v1"),
        replace(_policy().fields, manual_brom_recovery_required=False),
        replace(_policy().fields, automatic_rollback_proven=True),
    ],
)
def test_capsule_policy_digest_and_fields_fail_closed(policy: object) -> None:
    if isinstance(policy, rsb.Nano3RecoverySetCapsulePolicyFields):
        policy_binding = rsb.Nano3RecoverySetCapsulePolicyBinding(
            policy_sha256=_sha("untrusted-policy-value"), fields=policy
        )
    else:
        assert isinstance(policy, rsb.Nano3RecoverySetCapsulePolicyBinding)
        policy_binding = policy
    with pytest.raises(rsb.Nano3RecoverySetBindingError):
        _build(_expected(capsule_policy=policy_binding))


@pytest.mark.parametrize(
    "fields_value",
    [
        replace(_policy().fields, minimum_verified_copies=3),
        replace(
            _policy().fields,
            medium_image_sha256=_sha("validly-digested-wrong-medium"),
        ),
        replace(
            _policy().fields,
            medium_image_size_bytes=_PREFIX_SIZE + 4096,
        ),
    ],
)
def test_valid_capsule_policy_digest_cannot_bypass_field_cross_pins(
    fields_value: rsb.Nano3RecoverySetCapsulePolicyFields,
) -> None:
    policy = rsb.build_nano3_recovery_capsule_policy_binding(fields_value)
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="policy|medium"):
        _build(_expected(capsule_policy=policy))


def test_redundancy_requires_at_least_two_references() -> None:
    with pytest.raises(rsb.Nano3RecoverySetBindingError):
        _build(_expected(receipts=(_receipt(0),)))


def test_redundancy_floor_of_two_is_admitted_with_matching_current_checkpoint() -> None:
    expected = _expected(receipts=(_receipt(0), _receipt(1)))
    record = _build(expected)
    current = replace(_CURRENT_CHECKPOINT, fixture_counter=_PREDECESSOR_COUNTER + 2)
    facts = _structural_verify(record, expected, checkpoint=current)
    assert facts.last_fixture_counter == current.fixture_counter


def test_redundancy_rejects_more_than_fixed_maximum() -> None:
    receipts = tuple(_receipt(index) for index in range(65))
    with pytest.raises(rsb.Nano3RecoverySetBindingError):
        _build(_expected(receipts=receipts))


def test_redundancy_count_uses_non_positive_terminology() -> None:
    record = _build()
    decoded = _object(record)
    redundancy = decoded["redundancy"]
    assert isinstance(redundancy, dict)
    assert redundancy["receipt_reference_count"] == 3
    assert "verified_copy_count" not in redundancy
    assert b"verified_copy_count" not in record


@pytest.mark.parametrize(
    "receipts",
    [
        (
            replace(_receipt(0), fixture_counter=_PREDECESSOR_COUNTER + 2),
            _receipt(1),
            _receipt(2),
        ),
        (
            _receipt(0),
            replace(_receipt(1), fixture_counter=_PREDECESSOR_COUNTER + 3),
            replace(_receipt(2), fixture_counter=_PREDECESSOR_COUNTER + 4),
        ),
        (_receipt(1), _receipt(0), _receipt(2)),
    ],
)
def test_counter_chain_is_exactly_predecessor_plus_one(
    receipts: tuple[rsb.Nano3RecoverySetReceiptReference, ...],
) -> None:
    with pytest.raises(rsb.Nano3RecoverySetBindingError):
        _build(_expected(receipts=receipts))


@pytest.mark.parametrize(
    "field_name",
    [
        "receipt_id",
        "receipt_sha256",
        "medium_asset_id",
        "medium_hardware_identity_digest",
        "session_id",
        "fixture_counter",
    ],
)
def test_set_level_receipt_identities_are_unique(field_name: str) -> None:
    receipts = list(_expected().receipts)
    receipts[1] = replace(receipts[1], **{field_name: getattr(receipts[0], field_name)})
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="unique|counter"):
        _build(_expected(receipts=tuple(receipts)))


@pytest.mark.parametrize(
    "expected",
    [
        _expected(capsule_sha256="0" * 64),
        _expected(
            payload=replace(_PAYLOAD, immutable_prefix_sha256="0" * 64),
            capsule_policy=_policy(),
        ),
        _expected(checkpoint=replace(_CHECKPOINT, checkpoint_sha256="0" * 64)),
        _expected(current_checkpoint=replace(_CURRENT_CHECKPOINT, checkpoint_sha256="0" * 64)),
        _expected(
            checkpoint=replace(
                _CHECKPOINT,
                checkpoint_id="00000000-0000-0000-0000-000000000000",
            )
        ),
        _expected(campaign=replace(_CAMPAIGN, host_challenge="0" * 64)),
        _expected(campaign=replace(_CAMPAIGN, fixture_key_id="ed25519-sha256:" + "0" * 64)),
        _expected(
            receipts=(
                replace(_receipt(0), receipt_sha256="0" * 64),
                _receipt(1),
                _receipt(2),
            )
        ),
        _expected(
            receipts=(
                replace(_receipt(0), medium_hardware_identity_digest="0" * 64),
                _receipt(1),
                _receipt(2),
            )
        ),
        _expected(
            receipts=(
                replace(_receipt(0), host_challenge="0" * 64),
                _receipt(1),
                _receipt(2),
            )
        ),
        _expected(
            receipts=(
                replace(_receipt(0), fixture_key_id="ed25519-sha256:" + "0" * 64),
                _receipt(1),
                _receipt(2),
            )
        ),
    ],
)
def test_all_cryptographic_identity_hashes_are_nonzero(
    expected: rsb.Nano3RecoverySetExpectedBindings,
) -> None:
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="nonzero|digest"):
        _build(expected)


def test_expected_bindings_and_receipts_must_be_typed() -> None:
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="typed independent"):
        rsb.build_nano3_recovery_set_binding(expected_bindings={})  # type: ignore[arg-type]
    expected = _expected()
    untyped_receipts = replace(expected, receipts=list(expected.receipts))  # type: ignore[arg-type]
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="typed tuple"):
        _build(untyped_receipts)


def test_record_must_match_independent_expected_bindings_exactly() -> None:
    expected = _expected()
    other = _expected(capsule_sha256=_sha("other-capsule"))
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="independent expected"):
        _structural_verify(_build(expected), other)


@pytest.mark.parametrize(
    ("path", "key"),
    [
        ((), "unknown"),
        (("payload",), "unknown"),
        (("campaign",), "unknown"),
        (("predecessor_checkpoint",), "unknown"),
        (("current_checkpoint",), "unknown"),
        (("capsule_policy", "fields"), "unknown"),
        (("receipts", 0), "unknown"),
    ],
)
def test_closed_schema_rejects_unknown_nested_keys(path: tuple[object, ...], key: str) -> None:
    root = _object(_build())
    value: object = root
    for component in path:
        if isinstance(component, int):
            assert isinstance(value, list)
            value = value[component]
        else:
            assert isinstance(value, dict)
            value = value[component]
    assert isinstance(value, dict)
    value[key] = "unexpected"
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="keys mismatch"):
        rsb.parse_nano3_recovery_set_binding(_encode(root))


def test_closed_schema_rejects_missing_root_and_nested_keys() -> None:
    root = _object(_build())
    del root["capsule_sha256"]
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="missing"):
        rsb.parse_nano3_recovery_set_binding(_encode(root))

    root = _object(_build())
    payload = root["payload"]
    assert isinstance(payload, dict)
    del payload["receipt_journal_size_bytes"]
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="missing"):
        rsb.parse_nano3_recovery_set_binding(_encode(root))


@pytest.mark.parametrize(
    "record",
    [
        b'{"duplicate":1,"duplicate":2}\n',
        b'{"number":1.5}\n',
        b'{"number":NaN}\n',
        b'{"text":"\xff"}\n',
    ],
)
def test_parser_rejects_duplicate_noninteger_and_non_ascii_json(record: bytes) -> None:
    with pytest.raises(rsb.Nano3RecoverySetBindingError):
        rsb.parse_nano3_recovery_set_binding(record)


def test_parser_requires_exact_canonical_newline_terminated_json() -> None:
    record = _build()
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="canonical"):
        rsb.parse_nano3_recovery_set_binding(record[:-1])
    pretty = json.dumps(_object(record), indent=2).encode("ascii") + b"\n"
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="canonical"):
        rsb.parse_nano3_recovery_set_binding(pretty)


def test_parser_rejects_empty_and_oversize_input() -> None:
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="size"):
        rsb.parse_nano3_recovery_set_binding(b"")
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="size"):
        rsb.parse_nano3_recovery_set_binding(
            b"{" + b" " * rsb.NANO3_RECOVERY_SET_BINDING_MAX_BYTES + b"}"
        )


def test_json_depth_bomb_fails_closed_within_size_bound() -> None:
    record = b"[" * 2000 + b"0" + b"]" * 2000
    with pytest.raises(rsb.Nano3RecoverySetBindingError):
        rsb.parse_nano3_recovery_set_binding(record)


def test_parser_translates_recursion_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_recursion(*args: object, **kwargs: object) -> object:
        del args, kwargs
        raise RecursionError("depth bomb")

    monkeypatch.setattr(rsb.json, "loads", raise_recursion)
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="nesting"):
        rsb.parse_nano3_recovery_set_binding(b"{}\n")


def test_canonical_serializer_translates_recursion_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def raise_recursion(*args: object, **kwargs: object) -> str:
        del args, kwargs
        raise RecursionError("depth bomb")

    monkeypatch.setattr(rsb.json, "dumps", raise_recursion)
    with pytest.raises(rsb.Nano3RecoverySetBindingError, match="nesting"):
        rsb.canonical_nano3_recovery_set_binding_bytes({})


def test_only_canonical_counter_order_can_build() -> None:
    canonical = _expected().receipts
    assert _build(_expected(receipts=canonical))
    for permutation in itertools.permutations(canonical):
        if permutation == canonical:
            continue
        with pytest.raises(rsb.Nano3RecoverySetBindingError):
            _build(_expected(receipts=permutation))
