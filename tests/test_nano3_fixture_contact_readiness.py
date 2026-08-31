# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for the pure Nano 3 pre-contact composite verifier."""

from __future__ import annotations

import hashlib
import json
from dataclasses import fields, replace
from typing import Dict, Optional

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_contact_readiness as cr
from dcent_toolbox.core import nano3_recovery_set_binding as rsb


NOW = 2_000_000_000
PREFIX_SIZE = 128 * 1024 * 1024
JOURNAL_SIZE = 64 * 1024
PREVIOUS_RECOVERY_COUNTER = 40
ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493
MIXED_ORDER_POINT = bytes.fromhex(
    "998b978783ff63c9d999815d79938d308f255c0578586c297bdcf8d4eb99118a"
)


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def _uuid(number: int) -> str:
    return f"00000000-0000-4000-8000-{number:012d}"


def _key(seed: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


READINESS_KEY = _key(1)
CHECKPOINT_KEY = _key(2)
SAFETY_KEY = _key(3)
PRIMARY_KEY = _key(4)
SECONDARY_KEY = _key(5)


def _public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _key_id(key: Ed25519PrivateKey) -> str:
    return "ed25519-sha256:" + hashlib.sha256(_public(key)).hexdigest()


def _authorization(
    key: Ed25519PrivateKey, role: str, purpose: str
) -> cr.Nano3FixtureContactRoleAuthorization:
    return _authorization_for_public(_public(key), role, purpose)


def _authorization_for_public(
    public_key: bytes, role: str, purpose: str
) -> cr.Nano3FixtureContactRoleAuthorization:
    digest = hashlib.sha256(public_key).hexdigest()
    return cr.Nano3FixtureContactRoleAuthorization(
        role=role,
        purpose=purpose,
        key_id="ed25519-sha256:" + digest,
        public_key_sha256=digest,
    )


def _signer(key: Ed25519PrivateKey, role: str, purpose: str) -> cr.Nano3FixtureContactSigner:
    return cr.Nano3FixtureContactSigner(
        algorithm="ed25519",
        fixture_key_id=_key_id(key),
        role=role,
        purpose=purpose,
        signature_format="detached-raw-64",
    )


def _measurement(
    number: int, unit: str, value: int, uncertainty: int
) -> cr.Nano3FixtureContactMeasurement:
    return cr.Nano3FixtureContactMeasurement(
        channel_id=f"measurement-channel-{number}",
        unit=unit,
        calibration_id=f"calibration-{number}",
        calibration_sha256=_sha(f"calibration-{number}"),
        sample_id=_uuid(100 + number),
        acquisition_id=_uuid(200 + number),
        sampled_at_utc=NOW - 3,
        sample_sha256=_sha(f"sample-{number}"),
        measured_value=value,
        uncertainty=uncertainty,
    )


def _contactor(number: int) -> cr.Nano3FixtureContactContactorChannel:
    return cr.Nano3FixtureContactContactorChannel(
        channel_id=f"contactor-channel-{number}",
        command_state="fixture-claimed-open",
        command_acquisition_id=_uuid(300 + number * 2),
        command_sampled_at_utc=NOW - 9,
        command_sample_sha256=_sha(f"contactor-command-{number}"),
        edm_state="fixture-claimed-open",
        edm_acquisition_id=_uuid(301 + number * 2),
        edm_sampled_at_utc=NOW - 8,
        edm_sample_sha256=_sha(f"contactor-edm-{number}"),
    )


def _watchdog(number: int) -> cr.Nano3FixtureContactWatchdog:
    return cr.Nano3FixtureContactWatchdog(
        source_id=f"independent-watchdog-source-{number}",
        state="fixture-claimed-healthy",
        heartbeat_id=_uuid(400 + number),
        heartbeat_at_utc=NOW - 3,
        heartbeat_sha256=_sha(f"watchdog-heartbeat-{number}"),
    )


def _thresholds() -> cr.Nano3FixtureContactThresholds:
    return cr.Nano3FixtureContactThresholds(
        rail=cr.Nano3FixtureContactChannelThreshold("millivolts", 0, 100, 10),
        current=cr.Nano3FixtureContactChannelThreshold("milliamps", 0, 50, 5),
        fixture_temperature=cr.Nano3FixtureContactChannelThreshold(
            "millicelsius", 0, 70_000, 1_000
        ),
        charger_temperature=cr.Nano3FixtureContactChannelThreshold(
            "millicelsius", 0, 80_000, 1_000
        ),
        cable_temperature=cr.Nano3FixtureContactChannelThreshold("millicelsius", 0, 70_000, 1_000),
    )


def _object(raw: bytes) -> Dict[str, object]:
    value = json.loads(raw)
    assert isinstance(value, dict)
    return value


def _encode(value: Dict[str, object]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


class Bundle:
    expected: cr.Nano3FixtureContactReadinessExpectedBindings
    record: bytes
    record_signature: bytes
    checkpoint: bytes
    checkpoint_signature: bytes
    safety: bytes
    safety_signature: bytes
    recovery_set: bytes
    media: tuple[bytes, bytes]
    media_signatures: tuple[bytes, bytes]


def _bundle(
    *,
    recovery_receipt_count: int = 2,
    recovery_minimum_copies: int = 2,
    checkpoint_committed_at: int = NOW - 11,
    historical_receipt_expires_at: Optional[int] = None,
) -> Bundle:
    result = Bundle()
    session = cr.Nano3FixtureContactSession(
        session_id=_uuid(1), campaign_id=_uuid(2), host_challenge=_sha("challenge")
    )
    fixture = cr.Nano3FixtureContactIdentity(
        fixture_asset_id="fixture-asset-01",
        fixture_firmware_revision="fixture-fw-r7",
        fixture_firmware_sha256=_sha("fixture-fw"),
        station_asset_id="station-asset-01",
        station_firmware_revision="station-fw-r4",
        station_firmware_sha256=_sha("station-fw"),
        controller_asset_id="controller-asset-01",
        controller_firmware_revision="controller-fw-r9",
        controller_firmware_sha256=_sha("controller-fw"),
        fixture_key_id=_key_id(READINESS_KEY),
    )
    power = cr.Nano3FixtureContactPowerChain(
        power_fixture_asset_id="power-fixture-01",
        power_fixture_serial="power-fixture-serial-01",
        charger_asset_id="charger-01",
        charger_serial="charger-serial-01",
        cable_asset_id="cable-01",
        cable_serial="cable-serial-01",
        topology=cr.NANO3_FIXTURE_CONTACT_TOPOLOGY,
    )
    label_digest = cr.nano3_fixture_contact_label_correlation_sha256(
        session=session,
        fixture=fixture,
        fixture_label_id="nano3-fixture-label-01",
        power_chain=power,
    )
    target = cr.Nano3FixtureContactTarget(
        target_profile=cr.NANO3_FIXTURE_CONTACT_TARGET_PROFILE,
        fixture_label_id="nano3-fixture-label-01",
        fixture_label_correlation_sha256=label_digest,
        identity_scope=cr.NANO3_FIXTURE_CONTACT_IDENTITY_SCOPE,
    )
    counter_domain = cr.nano3_fixture_contact_counter_domain(
        fixture_key_id=fixture.fixture_key_id,
        controller_asset_id=fixture.controller_asset_id,
        campaign_id=session.campaign_id,
    )
    checkpoint = cr.Nano3FixtureContactDurableCheckpoint(
        schema=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA,
        domain=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA,
        role=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
        purpose=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
        checkpoint_id=_uuid(3),
        session=session,
        fixture_asset_id=fixture.fixture_asset_id,
        controller_asset_id=fixture.controller_asset_id,
        fixture_key_id=fixture.fixture_key_id,
        counter_domain=counter_domain,
        predecessor_counter=PREVIOUS_RECOVERY_COUNTER + recovery_receipt_count,
        committed_at_utc=checkpoint_committed_at,
        outcome="fixture-claimed-durable-log-committed",
        signer=_signer(
            CHECKPOINT_KEY,
            cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
            cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
        ),
    )
    result.checkpoint = cr.build_nano3_fixture_contact_checkpoint(checkpoint=checkpoint)
    result.checkpoint_signature = CHECKPOINT_KEY.sign(result.checkpoint)
    checkpoint_sha = hashlib.sha256(result.checkpoint).hexdigest()

    recovery_predecessor = rsb.Nano3RecoverySetCounterCheckpoint(
        checkpoint_id=_uuid(4),
        checkpoint_sha256=_sha("recovery-predecessor-checkpoint"),
        campaign_id=session.campaign_id,
        fixture_asset_id=fixture.fixture_asset_id,
        fixture_key_id=fixture.fixture_key_id,
        host_challenge=session.host_challenge,
        counter_domain=counter_domain,
        fixture_counter=PREVIOUS_RECOVERY_COUNTER,
    )
    recovery_current = rsb.Nano3RecoverySetCounterCheckpoint(
        checkpoint_id=checkpoint.checkpoint_id,
        checkpoint_sha256=checkpoint_sha,
        campaign_id=session.campaign_id,
        fixture_asset_id=fixture.fixture_asset_id,
        fixture_key_id=fixture.fixture_key_id,
        host_challenge=session.host_challenge,
        counter_domain=counter_domain,
        fixture_counter=checkpoint.predecessor_counter,
    )
    payload = rsb.Nano3RecoverySetPayloadBinding(
        format=rsb.NANO3_RECOVERY_SET_PAYLOAD_FORMAT,
        profile=rsb.NANO3_RECOVERY_SET_PAYLOAD_PROFILE,
        index_schema=rsb.NANO3_RECOVERY_SET_PAYLOAD_INDEX_SCHEMA,
        immutable_prefix_sha256=_sha("immutable-recovery-prefix"),
        immutable_prefix_size_bytes=PREFIX_SIZE,
        receipt_journal_offset=PREFIX_SIZE,
        receipt_journal_size_bytes=JOURNAL_SIZE,
    )

    def medium(index: int) -> cr.Nano3FixtureContactRecoveryMedium:
        initial = cr.Nano3FixtureContactRecoveryMedium(
            role=("recovery-primary", "recovery-secondary")[index],
            asset_id=f"recovery-medium-{index + 1}",
            serial=f"recovery-medium-serial-{index + 1}",
            hardware_identity_digest=_sha(f"temporary-medium-{index}"),
            identity_method=cr.NANO3_FIXTURE_CONTACT_MEDIA_IDENTITY_METHOD,
            presence_latch_state="fixture-claimed-present-latched",
            immutable_prefix_offset=0,
            immutable_prefix_size_bytes=payload.immutable_prefix_size_bytes,
            immutable_prefix_sha256=payload.immutable_prefix_sha256,
            opaque_journal_offset=payload.receipt_journal_offset,
            opaque_journal_size_bytes=payload.receipt_journal_size_bytes,
            opaque_journal_status="fixture-claimed-opaque-excluded-from-prefix",
            predecessor_checkpoint_id=recovery_predecessor.checkpoint_id,
            predecessor_checkpoint_sha256=recovery_predecessor.checkpoint_sha256,
            current_checkpoint_id=recovery_current.checkpoint_id,
            current_checkpoint_sha256=recovery_current.checkpoint_sha256,
            fixture_counter=PREVIOUS_RECOVERY_COUNTER + 1 + index,
            receipt_session_id=_uuid(10 + index),
            receipt_reference_semantics=(cr.NANO3_FIXTURE_CONTACT_RECEIPT_REFERENCE_SEMANTICS),
            historical_recovery_receipt_sha256=_sha(f"historical-recovery-receipt-{index}"),
            historical_receipt_issued_at_utc=NOW - 20 + index,
            historical_receipt_verified_at_utc=NOW - 15 + index,
            historical_receipt_expires_at_utc=(
                historical_receipt_expires_at
                if historical_receipt_expires_at is not None
                else NOW + 100 + index
            ),
            acquisition_id=_uuid(20 + index),
            acquired_at_utc=NOW - 3,
            acquisition_digest=_sha(f"medium-acquisition-{index}"),
            hardware_attestation_id=_uuid(30 + index),
            hardware_attestation_digest=_sha(f"medium-attestation-{index}"),
        )
        return replace(
            initial,
            hardware_identity_digest=cr.nano3_fixture_contact_medium_identity_sha256(
                medium=initial, campaign_id=session.campaign_id
            ),
        )

    media = (medium(0), medium(1))
    safety_initial = cr.Nano3FixtureContactSafetyState(
        contactor_a=_contactor(1),
        contactor_b=_contactor(2),
        estop=cr.Nano3FixtureContactEstopLoop(
            source_id="independent-estop-loop-01",
            state="fixture-claimed-healthy",
            acquisition_id=_uuid(500),
            sampled_at_utc=NOW - 3,
            sample_sha256=_sha("estop-loop-sample"),
        ),
        watchdog_a=_watchdog(1),
        watchdog_b=_watchdog(2),
        rail_state="fixture-claimed-off",
        rail=_measurement(1, "millivolts", 20, 5),
        current_state="fixture-claimed-off",
        current=_measurement(2, "milliamps", 10, 2),
        sensor_plausibility_state="fixture-claimed-plausible",
        thermal_inputs_state="fixture-claimed-present",
        fixture_temperature=_measurement(3, "millicelsius", 30_000, 500),
        charger_temperature=_measurement(4, "millicelsius", 35_000, 500),
        cable_temperature=_measurement(5, "millicelsius", 32_000, 500),
        anti_swap_continuity_state="fixture-claimed-continuity-ok",
        anti_swap_source_id="anti-swap-continuity-source-01",
        anti_swap_acquisition_id=_uuid(550),
        anti_swap_sampled_at_utc=NOW - 3,
        anti_swap_sample_sha256=_sha("anti-swap-continuity-sample"),
        anti_swap_binding_sha256=_sha("temporary-anti-swap"),
        target_hash_power_state="fixture-claimed-isolated",
        usb_latch=cr.Nano3FixtureContactUsbLatch(
            source_id="hardware-usb-no-contact-latch-01",
            state="fixture-claimed-not-contacted",
            acquisition_id=_uuid(600),
            sampled_at_utc=NOW - 3,
            sample_sha256=_sha("usb-no-contact-latch"),
        ),
        threshold_profile=cr.NANO3_FIXTURE_CONTACT_THRESHOLD_PROFILE,
        threshold_acquisition_profile_sha256=_sha("temporary-threshold-profile"),
    )
    anti_swap = cr.nano3_fixture_contact_anti_swap_sha256(
        session=session,
        fixture=fixture,
        target=target,
        power_chain=power,
        recovery_media=media,
        anti_swap_source_id=safety_initial.anti_swap_source_id,
        anti_swap_acquisition_id=safety_initial.anti_swap_acquisition_id,
        anti_swap_sampled_at_utc=safety_initial.anti_swap_sampled_at_utc,
        anti_swap_sample_sha256=safety_initial.anti_swap_sample_sha256,
    )
    safety_initial = replace(safety_initial, anti_swap_binding_sha256=anti_swap)
    thresholds = _thresholds()
    safety = replace(
        safety_initial,
        threshold_acquisition_profile_sha256=(
            cr.nano3_fixture_contact_threshold_acquisition_sha256(
                safety=safety_initial, thresholds=thresholds, session=session
            )
        ),
    )
    validity = cr.Nano3FixtureContactValidity(
        issued_at_utc=NOW - 10,
        observed_at_utc=NOW - 2,
        expires_at_utc=NOW + 10,
    )

    def envelope(
        key: Ed25519PrivateKey,
        role: str,
        purpose: str,
        payload_type: str,
        payload: Dict[str, object],
    ) -> bytes:
        payload_hash = hashlib.sha256(
            (cr.NANO3_FIXTURE_CONTACT_PAYLOAD_DOMAIN + "\x00").encode("ascii")
            + cr.canonical_nano3_fixture_contact_readiness_bytes(
                {"payload_type": payload_type, "payload": payload}
            )
        ).hexdigest()
        return cr.build_nano3_fixture_contact_evidence(
            envelope=cr.Nano3FixtureContactEvidenceEnvelope(
                schema=cr.NANO3_FIXTURE_CONTACT_EVIDENCE_SCHEMA,
                domain=cr.NANO3_FIXTURE_CONTACT_EVIDENCE_SCHEMA,
                role=role,
                purpose=purpose,
                session=session,
                fixture_asset_id=fixture.fixture_asset_id,
                station_asset_id=fixture.station_asset_id,
                controller_asset_id=fixture.controller_asset_id,
                fixture_key_id=fixture.fixture_key_id,
                target_label_correlation_sha256=target.fixture_label_correlation_sha256,
                anti_swap_binding_sha256=safety.anti_swap_binding_sha256,
                payload_type=payload_type,
                payload_sha256=payload_hash,
                validity=validity,
                signer=_signer(key, role, purpose),
            )
        )

    safety_mapping = _object(
        cr.build_nano3_fixture_contact_readiness(
            expected_bindings=cr.Nano3FixtureContactReadinessExpectedBindings(
                session=session,
                fixture=fixture,
                target=target,
                release=cr.Nano3FixtureContactReleaseBindings(
                    *tuple(_sha(f"temporary-release-{i}") for i in range(10))
                ),
                recovery=cr.Nano3FixtureContactRecoveryBindings(
                    _sha("temporary-capsule"), _sha("temporary-set")
                ),
                power_chain=power,
                recovery_media=media,
                safety=safety,
                thresholds=thresholds,
                counter=cr.Nano3FixtureContactCounterState(
                    counter_domain,
                    checkpoint.checkpoint_id,
                    checkpoint_sha,
                    checkpoint.predecessor_counter,
                    checkpoint.predecessor_counter + 1,
                ),
                validity=validity,
                signer=_signer(
                    READINESS_KEY,
                    cr.NANO3_FIXTURE_CONTACT_OBSERVER_ROLE,
                    cr.NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE,
                ),
                readiness_key_authorization=_authorization(
                    READINESS_KEY,
                    cr.NANO3_FIXTURE_CONTACT_OBSERVER_ROLE,
                    cr.NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE,
                ),
                checkpoint_key_authorization=_authorization(
                    CHECKPOINT_KEY,
                    cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
                    cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
                ),
                safety_key_authorization=_authorization(
                    SAFETY_KEY,
                    cr.NANO3_FIXTURE_CONTACT_SAFETY_ROLE,
                    cr.NANO3_FIXTURE_CONTACT_SAFETY_PURPOSE,
                ),
                recovery_medium_key_authorizations=(
                    _authorization(
                        PRIMARY_KEY,
                        "recovery-primary-observer",
                        cr.NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE,
                    ),
                    _authorization(
                        SECONDARY_KEY,
                        "recovery-secondary-observer",
                        cr.NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE,
                    ),
                ),
                recovery_set_expected_bindings=None,  # type: ignore[arg-type]
            )
        )
    )["safety"]
    assert isinstance(safety_mapping, dict)
    result.safety = envelope(
        SAFETY_KEY,
        cr.NANO3_FIXTURE_CONTACT_SAFETY_ROLE,
        cr.NANO3_FIXTURE_CONTACT_SAFETY_PURPOSE,
        "pre-contact-safety",
        safety_mapping,
    )
    result.safety_signature = SAFETY_KEY.sign(result.safety)

    medium_raw = []
    medium_signatures = []
    for index, item in enumerate(media):
        key = (PRIMARY_KEY, SECONDARY_KEY)[index]
        mapping = _object(
            cr.build_nano3_fixture_contact_readiness(
                expected_bindings=replace(
                    cr.Nano3FixtureContactReadinessExpectedBindings(
                        session=session,
                        fixture=fixture,
                        target=target,
                        release=cr.Nano3FixtureContactReleaseBindings(
                            *tuple(_sha(f"medium-release-{i}") for i in range(10))
                        ),
                        recovery=cr.Nano3FixtureContactRecoveryBindings(
                            _sha("medium-capsule"), _sha("medium-set")
                        ),
                        power_chain=power,
                        recovery_media=media,
                        safety=safety,
                        thresholds=thresholds,
                        counter=cr.Nano3FixtureContactCounterState(
                            counter_domain,
                            checkpoint.checkpoint_id,
                            checkpoint_sha,
                            checkpoint.predecessor_counter,
                            checkpoint.predecessor_counter + 1,
                        ),
                        validity=validity,
                        signer=_signer(
                            READINESS_KEY,
                            cr.NANO3_FIXTURE_CONTACT_OBSERVER_ROLE,
                            cr.NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE,
                        ),
                        readiness_key_authorization=_authorization(
                            READINESS_KEY,
                            cr.NANO3_FIXTURE_CONTACT_OBSERVER_ROLE,
                            cr.NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE,
                        ),
                        checkpoint_key_authorization=_authorization(
                            CHECKPOINT_KEY,
                            cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
                            cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
                        ),
                        safety_key_authorization=_authorization(
                            SAFETY_KEY,
                            cr.NANO3_FIXTURE_CONTACT_SAFETY_ROLE,
                            cr.NANO3_FIXTURE_CONTACT_SAFETY_PURPOSE,
                        ),
                        recovery_medium_key_authorizations=(),
                        recovery_set_expected_bindings=None,  # type: ignore[arg-type]
                    )
                ),
            )
        )["recovery_media"][index]
        assert isinstance(mapping, dict)
        raw = envelope(
            key,
            f"{item.role}-observer",
            cr.NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE,
            item.role,
            mapping,
        )
        medium_raw.append(raw)
        medium_signatures.append(key.sign(raw))
    result.media = (medium_raw[0], medium_raw[1])
    result.media_signatures = (medium_signatures[0], medium_signatures[1])

    campaign = rsb.Nano3RecoverySetCampaign(
        campaign_id=session.campaign_id,
        fixture_asset_id=fixture.fixture_asset_id,
        fixture_key_id=fixture.fixture_key_id,
        host_challenge=session.host_challenge,
        counter_domain=counter_domain,
    )
    receipt_media = list(media)
    for index in range(2, recovery_receipt_count):
        receipt_media.append(
            replace(
                media[-1],
                asset_id=f"recovery-medium-{index + 1}",
                serial=f"recovery-medium-serial-{index + 1}",
                hardware_identity_digest=_sha(f"extra-medium-identity-{index}"),
                fixture_counter=PREVIOUS_RECOVERY_COUNTER + 1 + index,
                receipt_session_id=_uuid(10 + index),
                historical_recovery_receipt_sha256=_sha(f"historical-recovery-receipt-{index}"),
                historical_receipt_issued_at_utc=NOW - 20 + index,
                historical_receipt_verified_at_utc=NOW - 15 + index,
                historical_receipt_expires_at_utc=(
                    historical_receipt_expires_at
                    if historical_receipt_expires_at is not None
                    else NOW + 100 + index
                ),
            )
        )
    receipts = tuple(
        rsb.Nano3RecoverySetReceiptReference(
            receipt_id=_uuid(50 + index),
            receipt_sha256=item.historical_recovery_receipt_sha256,
            capsule_sha256=_sha("recovery-capsule"),
            bytes_read_back=payload.immutable_prefix_size_bytes,
            readback_sha256=payload.immutable_prefix_sha256,
            campaign_id=session.campaign_id,
            medium_asset_id=item.asset_id,
            medium_hardware_identity_digest=item.hardware_identity_digest,
            session_id=item.receipt_session_id,
            fixture_asset_id=fixture.fixture_asset_id,
            host_challenge=session.host_challenge,
            counter_domain=counter_domain,
            fixture_counter=item.fixture_counter,
            fixture_key_id=fixture.fixture_key_id,
            issued_at_utc=NOW - 20 + index,
            verified_at_utc=NOW - 15 + index,
            expires_at_utc=NOW + 100 + index,
        )
        for index, item in enumerate(receipt_media)
    )
    policy_fields = rsb.Nano3RecoverySetCapsulePolicyFields(
        independence_class=rsb.NANO3_RECOVERY_SET_INDEPENDENCE_CLASS,
        minimum_verified_copies=recovery_minimum_copies,
        medium_image_size_bytes=payload.immutable_prefix_size_bytes,
        medium_image_sha256=payload.immutable_prefix_sha256,
        manual_brom_recovery_required=True,
        automatic_rollback_proven=False,
    )
    recovery_expected = rsb.Nano3RecoverySetExpectedBindings(
        capsule_sha256=_sha("recovery-capsule"),
        capsule_policy=rsb.build_nano3_recovery_capsule_policy_binding(policy_fields),
        payload=payload,
        minimum_required_copies=recovery_minimum_copies,
        campaign=campaign,
        predecessor_checkpoint=recovery_predecessor,
        current_checkpoint=recovery_current,
        receipts=receipts,
    )
    result.recovery_set = rsb.build_nano3_recovery_set_binding(expected_bindings=recovery_expected)
    recovery_set_digest = rsb.nano3_recovery_set_binding_sha256(result.recovery_set)
    expected = cr.Nano3FixtureContactReadinessExpectedBindings(
        session=session,
        fixture=fixture,
        target=target,
        release=cr.Nano3FixtureContactReleaseBindings(
            release_manifest_sha256=_sha("manifest"),
            image_sha256=_sha("image"),
            rollback_sha256=_sha("rollback"),
            loader_sha256=_sha("loader"),
            qualification_record_sha256=_sha("qualification"),
            protected_evidence_sha256=_sha("protected-evidence"),
            fixture_run_receipt_sha256=_sha("fixture-run-receipt"),
            protected_proof_sha256=_sha("protected-proof"),
            permit_sha256=_sha("permit"),
            permit_nonce=_sha("permit-nonce"),
        ),
        recovery=cr.Nano3FixtureContactRecoveryBindings(
            recovery_capsule_sha256=recovery_expected.capsule_sha256,
            recovery_set_binding_sha256=recovery_set_digest,
        ),
        power_chain=power,
        recovery_media=media,
        safety=safety,
        thresholds=thresholds,
        counter=cr.Nano3FixtureContactCounterState(
            counter_domain=counter_domain,
            predecessor_checkpoint_id=checkpoint.checkpoint_id,
            predecessor_checkpoint_sha256=checkpoint_sha,
            predecessor_counter=checkpoint.predecessor_counter,
            current_counter=checkpoint.predecessor_counter + 1,
        ),
        validity=validity,
        signer=_signer(
            READINESS_KEY,
            cr.NANO3_FIXTURE_CONTACT_OBSERVER_ROLE,
            cr.NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE,
        ),
        readiness_key_authorization=_authorization(
            READINESS_KEY,
            cr.NANO3_FIXTURE_CONTACT_OBSERVER_ROLE,
            cr.NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE,
        ),
        checkpoint_key_authorization=_authorization(
            CHECKPOINT_KEY,
            cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
            cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
        ),
        safety_key_authorization=_authorization(
            SAFETY_KEY,
            cr.NANO3_FIXTURE_CONTACT_SAFETY_ROLE,
            cr.NANO3_FIXTURE_CONTACT_SAFETY_PURPOSE,
        ),
        recovery_medium_key_authorizations=(
            _authorization(
                PRIMARY_KEY,
                "recovery-primary-observer",
                cr.NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE,
            ),
            _authorization(
                SECONDARY_KEY,
                "recovery-secondary-observer",
                cr.NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE,
            ),
        ),
        recovery_set_expected_bindings=recovery_expected,
    )
    result.expected = expected
    result.record = cr.build_nano3_fixture_contact_readiness(expected_bindings=expected)
    result.record_signature = READINESS_KEY.sign(result.record)
    return result


def _verify(
    bundle: Optional[Bundle] = None, **overrides: object
) -> cr.Nano3FixtureContactReadinessVerification:
    value = bundle or _bundle()
    arguments: Dict[str, object] = {
        "record_bytes": value.record,
        "signature": value.record_signature,
        "fixture_public_key": _public(READINESS_KEY),
        "expected_bindings": value.expected,
        "verification_time_utc": NOW,
        "predecessor_checkpoint_bytes": value.checkpoint,
        "predecessor_checkpoint_signature": value.checkpoint_signature,
        "predecessor_checkpoint_public_key": _public(CHECKPOINT_KEY),
        "safety_evidence_bytes": value.safety,
        "safety_evidence_signature": value.safety_signature,
        "safety_evidence_public_key": _public(SAFETY_KEY),
        "recovery_set_binding_bytes": value.recovery_set,
        "recovery_medium_evidence_bytes": value.media,
        "recovery_medium_evidence_signatures": value.media_signatures,
        "recovery_medium_evidence_public_keys": (
            _public(PRIMARY_KEY),
            _public(SECONDARY_KEY),
        ),
    }
    arguments.update(overrides)
    return cr.verify_nano3_fixture_contact_readiness(**arguments)  # type: ignore[arg-type]


def _self_consistent_safety_overrides(
    bundle: Bundle, safety: cr.Nano3FixtureContactSafetyState
) -> Dict[str, object]:
    safety = replace(
        safety,
        threshold_acquisition_profile_sha256=(
            cr.nano3_fixture_contact_threshold_acquisition_sha256(
                safety=safety,
                thresholds=bundle.expected.thresholds,
                session=bundle.expected.session,
            )
        ),
    )
    expected = replace(bundle.expected, safety=safety)
    record = cr.build_nano3_fixture_contact_readiness(expected_bindings=expected)
    record_object = _object(record)
    safety_payload = record_object["safety"]
    assert isinstance(safety_payload, dict)
    payload_sha256 = hashlib.sha256(
        (cr.NANO3_FIXTURE_CONTACT_PAYLOAD_DOMAIN + "\x00").encode("ascii")
        + cr.canonical_nano3_fixture_contact_readiness_bytes(
            {"payload_type": "pre-contact-safety", "payload": safety_payload}
        )
    ).hexdigest()
    envelope = _object(bundle.safety)
    envelope["payload_sha256"] = payload_sha256
    safety_evidence = _encode(envelope)
    return {
        "record_bytes": record,
        "signature": READINESS_KEY.sign(record),
        "expected_bindings": expected,
        "safety_evidence_bytes": safety_evidence,
        "safety_evidence_signature": SAFETY_KEY.sign(safety_evidence),
    }


def test_real_composite_round_trip_is_non_authorizing() -> None:
    result = _verify()
    assert result.record.schema == cr.NANO3_FIXTURE_CONTACT_READINESS_SCHEMA
    assert result.device_contact == "none"
    for name in (
        "trusted_time_proven",
        "physical_state_proven",
        "recovery_media_identity_proven",
        "recovery_media_durability_proven",
        "recovery_structural_verification_proven",
        "historical_recovery_receipt_signatures_verified",
        "counter_persistence_proven",
        "target_fixture_label_identity_proven",
        "fixture_key_trusted",
        "authorizes_device_contact",
        "authorizes_erase",
        "authorizes_mutation",
    ):
        assert getattr(result, name) is False


def test_v2_domain_is_exact_and_historical_v1_is_rejected() -> None:
    bundle = _bundle()
    assert cr.NANO3_FIXTURE_CONTACT_READINESS_SCHEMA.endswith(".v2")
    root = _object(bundle.record)
    assert root["schema"] == cr.NANO3_FIXTURE_CONTACT_READINESS_SCHEMA
    assert root["domain"] == cr.NANO3_FIXTURE_CONTACT_READINESS_SCHEMA
    root["schema"] = cr.NANO3_FIXTURE_CONTACT_READINESS_HISTORICAL_SCHEMA
    root["domain"] = cr.NANO3_FIXTURE_CONTACT_READINESS_HISTORICAL_SCHEMA
    with pytest.raises(
        cr.Nano3FixtureContactReadinessError,
        match="schema/domain mismatch",
    ):
        cr.parse_nano3_fixture_contact_readiness(_encode(root))


@pytest.mark.parametrize(
    "field_name",
    ("protected_evidence_sha256", "fixture_run_receipt_sha256"),
)
def test_v2_exactly_binds_raw_promotion_evidence_and_receipt(
    field_name: str,
) -> None:
    bundle = _bundle()
    changed = replace(
        bundle.expected,
        release=replace(
            bundle.expected.release,
            **{field_name: _sha(f"spliced-{field_name}")},
        ),
    )
    changed_record = cr.build_nano3_fixture_contact_readiness(
        expected_bindings=changed
    )
    with pytest.raises(
        cr.Nano3FixtureContactReadinessError,
        match="independent expected bindings",
    ):
        _verify(
            bundle,
            record_bytes=changed_record,
            signature=READINESS_KEY.sign(changed_record),
        )


def test_no_exact_unit_wording_or_positive_result_constructor() -> None:
    names = {item.name for item in fields(cr.Nano3FixtureContactReadinessVerification)}
    assert not any("exact_unit" in name for name in names)
    with pytest.raises(TypeError):
        cr.Nano3FixtureContactReadinessVerification(
            record=cr.parse_nano3_fixture_contact_readiness(_bundle().record),
            record_sha256=_sha("record"),
            fixture_key_id=_key_id(READINESS_KEY),
            verification_time_utc=NOW,
            physical_state_proven=True,
        )


@pytest.mark.parametrize(
    ("argument", "value"),
    (
        ("signature", b"x" * 63),
        ("fixture_public_key", b"x" * 31),
        ("predecessor_checkpoint_signature", b"x" * 63),
        ("safety_evidence_signature", b"x" * 63),
        ("recovery_medium_evidence_signatures", (b"x" * 63, b"x" * 64)),
    ),
)
def test_signature_and_key_sizes_fail_closed(argument: str, value: object) -> None:
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(**{argument: value})


@pytest.mark.parametrize(
    ("argument", "value"),
    (
        ("signature", b"x" * 64),
        ("predecessor_checkpoint_signature", b"x" * 64),
        ("safety_evidence_signature", b"x" * 64),
        ("recovery_medium_evidence_signatures", (b"x" * 64, b"y" * 64)),
    ),
)
def test_invalid_detached_signatures_fail(argument: str, value: object) -> None:
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(**{argument: value})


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
def test_contact_role_rejects_small_order_and_noncanonical_public_keys(
    invalid_public_key: bytes,
) -> None:
    bundle = _bundle()
    authorization = _authorization_for_public(
        invalid_public_key,
        cr.NANO3_FIXTURE_CONTACT_OBSERVER_ROLE,
        cr.NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE,
    )
    expected = replace(bundle.expected, readiness_key_authorization=authorization)

    with pytest.raises(
        cr.Nano3FixtureContactReadinessError,
        match="small-order|non-canonical|curve point|prime-order",
    ):
        _verify(
            bundle,
            fixture_public_key=invalid_public_key,
            expected_bindings=expected,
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
def test_contact_signature_r_requires_strict_prime_subgroup(invalid_r: bytes) -> None:
    with pytest.raises(
        cr.Nano3FixtureContactReadinessError,
        match="small-order|non-canonical|curve point|prime-order",
    ):
        _verify(signature=invalid_r + b"\x00" * 32)


def test_contact_signature_s_plus_subgroup_order_is_rejected() -> None:
    bundle = _bundle()
    valid = READINESS_KEY.sign(bundle.record)
    noncanonical_s = int.from_bytes(valid[32:], "little") + ED25519_SUBGROUP_ORDER
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="canonical.*scalar"):
        _verify(bundle, signature=valid[:32] + noncanonical_s.to_bytes(32, "little"))


def test_all_five_contact_role_public_keys_use_strict_point_admission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_public_keys = {
        _public(READINESS_KEY),
        _public(CHECKPOINT_KEY),
        _public(SAFETY_KEY),
        _public(PRIMARY_KEY),
        _public(SECONDARY_KEY),
    }
    observed_public_keys = []
    original = cr._validate_ed25519_public_encoding

    def recording_validator(public_key: bytes, context: str) -> None:
        if context == "public key":
            observed_public_keys.append(public_key)
        original(public_key, context)

    monkeypatch.setattr(cr, "_validate_ed25519_public_encoding", recording_validator)
    assert _verify().device_contact == "none"
    assert set(observed_public_keys) == expected_public_keys


def test_all_five_contact_role_signatures_use_strict_encoding_admission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _bundle()
    expected_signatures = {
        bundle.record_signature,
        bundle.checkpoint_signature,
        bundle.safety_signature,
        *bundle.media_signatures,
    }
    observed_signatures = []
    original = cr._validate_ed25519_signature_encoding

    def recording_validator(signature: bytes, context: str) -> None:
        observed_signatures.append(signature)
        original(signature, context)

    monkeypatch.setattr(cr, "_validate_ed25519_signature_encoding", recording_validator)
    assert _verify(bundle).device_contact == "none"
    assert set(observed_signatures) == expected_signatures


def test_backend_universal_small_order_forgery_is_rejected_end_to_end() -> None:
    bundle = _bundle()
    forged_public_key = b"\x01" + b"\x00" * 31
    forged_authorization = _authorization_for_public(
        forged_public_key,
        cr.NANO3_FIXTURE_CONTACT_SAFETY_ROLE,
        cr.NANO3_FIXTURE_CONTACT_SAFETY_PURPOSE,
    )
    expected = replace(
        bundle.expected,
        safety_key_authorization=forged_authorization,
    )
    envelope = _object(bundle.safety)
    signer = envelope["signer"]
    assert isinstance(signer, dict)
    signer["fixture_key_id"] = forged_authorization.key_id
    forged_evidence = _encode(envelope)
    universal_forgery = forged_public_key + b"\x00" * 32

    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="small-order"):
        _verify(
            bundle,
            expected_bindings=expected,
            safety_evidence_bytes=forged_evidence,
            safety_evidence_signature=universal_forgery,
            safety_evidence_public_key=forged_public_key,
        )


def test_expiry_is_strict_half_open() -> None:
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="expired"):
        _verify(verification_time_utc=NOW + 10)


def test_future_skew_and_strict_age_boundaries() -> None:
    bundle = _bundle()
    assert _verify(bundle, verification_time_utc=NOW - 7).device_contact == "none"
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="future"):
        _verify(bundle, verification_time_utc=NOW - 8)
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="expired|age"):
        _verify(bundle, verification_time_utc=NOW + 30)


@pytest.mark.parametrize(
    ("name", "threshold"),
    (
        ("rail", cr.Nano3FixtureContactChannelThreshold("millivolts", 0, 24, 10)),
        ("current", cr.Nano3FixtureContactChannelThreshold("milliamps", 0, 11, 5)),
        (
            "fixture_temperature",
            cr.Nano3FixtureContactChannelThreshold("millicelsius", 30_000, 70_000, 1_000),
        ),
        (
            "charger_temperature",
            cr.Nano3FixtureContactChannelThreshold("millicelsius", 0, 35_499, 1_000),
        ),
        (
            "cable_temperature",
            cr.Nano3FixtureContactChannelThreshold("millicelsius", 0, 32_499, 1_000),
        ),
    ),
)
def test_each_channel_enforces_conservative_uncertainty(
    name: str, threshold: cr.Nano3FixtureContactChannelThreshold
) -> None:
    bundle = _bundle()
    changed = replace(
        bundle.expected,
        thresholds=replace(bundle.expected.thresholds, **{name: threshold}),
    )
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(bundle, expected_bindings=changed)


@pytest.mark.parametrize(
    "name", ("rail", "current", "fixture_temperature", "charger_temperature", "cable_temperature")
)
def test_each_channel_requires_positive_uncertainty_budget(name: str) -> None:
    bundle = _bundle()
    old = getattr(bundle.expected.thresholds, name)
    changed = replace(
        bundle.expected,
        thresholds=replace(
            bundle.expected.thresholds,
            **{name: replace(old, maximum_uncertainty=0)},
        ),
    )
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(bundle, expected_bindings=changed)


def test_sample_uncertainty_zero_is_rejected() -> None:
    bundle = _bundle()
    changed_safety = replace(
        bundle.expected.safety,
        rail=replace(bundle.expected.safety.rail, uncertainty=0),
    )
    changed = replace(bundle.expected, safety=changed_safety)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        cr.build_nano3_fixture_contact_readiness(expected_bindings=changed)


def test_units_calibration_and_acquisition_are_profile_bound() -> None:
    bundle = _bundle()
    for field_name, bad_value in (
        ("unit", "volts"),
        ("calibration_id", "swapped-calibration"),
        ("calibration_sha256", _sha("swapped-calibration")),
        ("sample_id", _uuid(999)),
        ("acquisition_id", _uuid(998)),
        ("sampled_at_utc", NOW - 4),
        ("sample_sha256", _sha("swapped-sample")),
    ):
        changed_safety = replace(
            bundle.expected.safety,
            rail=replace(bundle.expected.safety.rail, **{field_name: bad_value}),
        )
        changed = replace(bundle.expected, safety=changed_safety)
        with pytest.raises(cr.Nano3FixtureContactReadinessError):
            _verify(bundle, expected_bindings=changed)


def test_label_correlation_is_recomputed_not_copied() -> None:
    bundle = _bundle()
    forged_target = replace(
        bundle.expected.target,
        fixture_label_correlation_sha256=_sha("copied-forged-label-correlation"),
    )
    forged = replace(bundle.expected, target=forged_target)
    record = cr.build_nano3_fixture_contact_readiness(expected_bindings=forged)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(
            bundle,
            record_bytes=record,
            signature=READINESS_KEY.sign(record),
            expected_bindings=forged,
        )


def test_counter_domain_is_recomputed_and_no_caller_counter_exists() -> None:
    assert "independent_current_counter" not in (
        cr.verify_nano3_fixture_contact_readiness.__annotations__
    )
    bundle = _bundle()
    forged = replace(
        bundle.expected,
        counter=replace(bundle.expected.counter, counter_domain="sha256:" + _sha("forged")),
    )
    record = cr.build_nano3_fixture_contact_readiness(expected_bindings=forged)
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="domain"):
        _verify(
            bundle,
            record_bytes=record,
            signature=READINESS_KEY.sign(record),
            expected_bindings=forged,
        )


def test_raw_durable_checkpoint_is_mandatory_and_exact() -> None:
    bundle = _bundle()
    item = _object(bundle.checkpoint)
    item["predecessor_counter"] = PREVIOUS_RECOVERY_COUNTER + 1
    forged = _encode(item)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(
            bundle,
            predecessor_checkpoint_bytes=forged,
            predecessor_checkpoint_signature=CHECKPOINT_KEY.sign(forged),
        )


def test_checkpoint_must_precede_readiness_issue() -> None:
    bundle = _bundle()
    item = _object(bundle.checkpoint)
    item["committed_at_utc"] = NOW - 9
    forged = _encode(item)
    changed_expected = replace(
        bundle.expected,
        counter=replace(
            bundle.expected.counter,
            predecessor_checkpoint_sha256=hashlib.sha256(forged).hexdigest(),
        ),
    )
    record = cr.build_nano3_fixture_contact_readiness(expected_bindings=changed_expected)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(
            bundle,
            record_bytes=record,
            signature=READINESS_KEY.sign(record),
            expected_bindings=changed_expected,
            predecessor_checkpoint_bytes=forged,
            predecessor_checkpoint_signature=CHECKPOINT_KEY.sign(forged),
        )


def test_recovery_set_uses_domain_binding_digest_and_raw_bytes() -> None:
    bundle = _bundle()
    assert bundle.expected.recovery.recovery_set_binding_sha256 == (
        rsb.nano3_recovery_set_binding_sha256(bundle.recovery_set)
    )
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(bundle, recovery_set_binding_bytes=bundle.recovery_set + b" ")


@pytest.mark.parametrize(
    ("receipt_count", "minimum_copies"),
    ((3, 2), (3, 3)),
)
def test_contact_readiness_requires_exactly_two_receipts_and_minimum_two(
    receipt_count: int, minimum_copies: int
) -> None:
    bundle = _bundle(
        recovery_receipt_count=receipt_count,
        recovery_minimum_copies=minimum_copies,
    )
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="exactly two"):
        _verify(bundle)


def test_historical_receipts_must_be_live_without_expiry_grace() -> None:
    bundle = _bundle(historical_receipt_expires_at=NOW - 1)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(bundle)


def test_durable_checkpoint_must_follow_final_historical_verification() -> None:
    bundle = _bundle(checkpoint_committed_at=NOW - 16)
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="final historical"):
        _verify(bundle)


def test_historical_receipt_and_fresh_envelope_chronology_are_separate_and_bound() -> None:
    bundle = _bundle()
    record = cr.parse_nano3_fixture_contact_readiness(bundle.record)
    recovery_set = rsb.parse_nano3_recovery_set_binding(bundle.recovery_set)
    checkpoint = cr.parse_nano3_fixture_contact_checkpoint(bundle.checkpoint)
    for medium, receipt in zip(record.recovery_media, recovery_set.receipts):
        assert medium.historical_recovery_receipt_sha256 == receipt.receipt_sha256
        assert medium.historical_receipt_issued_at_utc == receipt.issued_at_utc
        assert medium.historical_receipt_verified_at_utc == receipt.verified_at_utc
        assert medium.historical_receipt_expires_at_utc == receipt.expires_at_utc
        assert receipt.verified_at_utc <= medium.acquired_at_utc
        assert hashlib.sha256(bundle.media[record.recovery_media.index(medium)]).hexdigest() != (
            receipt.receipt_sha256
        )
    assert recovery_set.receipts[-1].verified_at_utc <= checkpoint.committed_at_utc
    assert checkpoint.committed_at_utc <= record.validity.issued_at_utc


@pytest.mark.parametrize(
    "field_name",
    (
        "asset_id",
        "serial",
        "hardware_identity_digest",
        "hardware_attestation_id",
        "hardware_attestation_digest",
        "acquisition_id",
        "acquisition_digest",
        "receipt_session_id",
        "historical_recovery_receipt_sha256",
    ),
)
def test_underlying_medium_identities_and_acquisitions_must_be_pairwise_distinct(
    field_name: str,
) -> None:
    root = _object(_bundle().record)
    media = root["recovery_media"]
    assert isinstance(media, list) and len(media) == 2
    assert isinstance(media[0], dict) and isinstance(media[1], dict)
    media[1][field_name] = media[0][field_name]
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="unique"):
        cr.parse_nano3_fixture_contact_readiness(_encode(root))


@pytest.mark.parametrize(
    "field_name",
    (
        "immutable_prefix_offset",
        "immutable_prefix_size_bytes",
        "immutable_prefix_sha256",
        "opaque_journal_offset",
        "opaque_journal_size_bytes",
        "opaque_journal_status",
        "predecessor_checkpoint_id",
        "predecessor_checkpoint_sha256",
        "current_checkpoint_id",
        "current_checkpoint_sha256",
        "fixture_counter",
        "receipt_session_id",
        "serial",
        "hardware_attestation_digest",
    ),
)
def test_recovery_medium_prefix_journal_identity_and_checkpoint_fields_are_bound(
    field_name: str,
) -> None:
    bundle = _bundle()
    item = _object(bundle.media[0])
    item["payload_sha256"] = _sha(f"forged-{field_name}")
    forged = _encode(item)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(
            bundle,
            recovery_medium_evidence_bytes=(forged, bundle.media[1]),
            recovery_medium_evidence_signatures=(
                PRIMARY_KEY.sign(forged),
                bundle.media_signatures[1],
            ),
        )


def test_legacy_full_medium_readback_fields_are_not_in_readiness_schema() -> None:
    medium = _object(_bundle().record)["recovery_media"][0]
    assert isinstance(medium, dict)
    assert "readback_size_bytes" not in medium
    assert "readback_sha256" not in medium
    assert medium["immutable_prefix_offset"] == 0
    assert medium["opaque_journal_status"] == "fixture-claimed-opaque-excluded-from-prefix"
    assert medium["receipt_reference_semantics"] == (
        "historical-recovery-receipt-sha256-structural-reference-only-v1"
    )


@pytest.mark.parametrize(
    "path",
    (
        ("contactor_a", "command_state"),
        ("contactor_a", "edm_state"),
        ("contactor_b", "command_state"),
        ("contactor_b", "edm_state"),
        ("estop", "state"),
        ("watchdog_a", "state"),
        ("watchdog_b", "state"),
        ("rail_state",),
        ("current_state",),
        ("sensor_plausibility_state",),
        ("thermal_inputs_state",),
        ("anti_swap_continuity_state",),
        ("target_hash_power_state",),
        ("usb_latch", "state"),
    ),
)
def test_all_safety_states_are_closed_fixture_claims(path: tuple[str, ...]) -> None:
    bundle = _bundle()
    root = _object(bundle.record)
    node = root["safety"]
    assert isinstance(node, dict)
    for key in path[:-1]:
        node = node[key]
        assert isinstance(node, dict)
    node[path[-1]] = "true"
    forged = _encode(root)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        cr.parse_nano3_fixture_contact_readiness(forged)


def test_contactor_command_must_not_follow_edm_but_equality_is_admitted() -> None:
    root = _object(_bundle().record)
    safety = root["safety"]
    assert isinstance(safety, dict)
    channel = safety["contactor_a"]
    assert isinstance(channel, dict)
    channel["command_sampled_at_utc"] = channel["edm_sampled_at_utc"] + 1
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="after its EDM"):
        cr.parse_nano3_fixture_contact_readiness(_encode(root))
    root = _object(_bundle().record)
    safety = root["safety"]
    assert isinstance(safety, dict)
    channel = safety["contactor_a"]
    assert isinstance(channel, dict)
    channel["command_sampled_at_utc"] = channel["edm_sampled_at_utc"]
    parsed = cr.parse_nano3_fixture_contact_readiness(_encode(root))
    assert (
        parsed.safety.contactor_a.command_sampled_at_utc
        == parsed.safety.contactor_a.edm_sampled_at_utc
    )


@pytest.mark.parametrize("snapshot", ("rail", "current", "estop"))
def test_fully_bound_signed_pre_edm_final_snapshot_rejects(snapshot: str) -> None:
    bundle = _bundle()
    safety = bundle.expected.safety
    before_edm = NOW - 9
    if snapshot in {"rail", "current"}:
        safety = replace(
            safety,
            **{snapshot: replace(getattr(safety, snapshot), sampled_at_utc=before_edm)},
        )
    else:
        safety = replace(safety, estop=replace(safety.estop, sampled_at_utc=before_edm))
    overrides = _self_consistent_safety_overrides(bundle, safety)
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="after both EDM"):
        _verify(bundle, **overrides)


def test_final_snapshot_at_edm_boundary_is_admitted() -> None:
    bundle = _bundle()
    safety = replace(
        bundle.expected.safety,
        rail=replace(bundle.expected.safety.rail, sampled_at_utc=NOW - 8),
    )
    assert (
        _verify(bundle, **_self_consistent_safety_overrides(bundle, safety)).device_contact
        == "none"
    )


def test_final_snapshot_span_boundary_and_one_second_over() -> None:
    # The default fixture has EDM at NOW-8 and final snapshots at NOW-3:
    # the exact five-second maximum is admitted.
    bundle = _bundle()
    assert _verify(bundle).device_contact == "none"
    safety = replace(
        bundle.expected.safety,
        rail=replace(bundle.expected.safety.rail, sampled_at_utc=NOW - 2),
    )
    overrides = _self_consistent_safety_overrides(bundle, safety)
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="snapshot-span"):
        _verify(bundle, **overrides)


def test_independent_channels_and_sources_cannot_alias() -> None:
    root = _object(_bundle().record)
    safety = root["safety"]
    assert isinstance(safety, dict)
    contactor_a = safety["contactor_a"]
    contactor_b = safety["contactor_b"]
    watchdog_a = safety["watchdog_a"]
    watchdog_b = safety["watchdog_b"]
    assert all(
        isinstance(value, dict) for value in (contactor_a, contactor_b, watchdog_a, watchdog_b)
    )
    contactor_b["channel_id"] = contactor_a["channel_id"]  # type: ignore[index]
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        cr.parse_nano3_fixture_contact_readiness(_encode(root))
    root = _object(_bundle().record)
    safety = root["safety"]
    assert isinstance(safety, dict)
    watchdog_a = safety["watchdog_a"]
    watchdog_b = safety["watchdog_b"]
    assert isinstance(watchdog_a, dict) and isinstance(watchdog_b, dict)
    watchdog_b["source_id"] = watchdog_a["source_id"]
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        cr.parse_nano3_fixture_contact_readiness(_encode(root))


def test_all_acquisitions_must_be_inside_observation_window() -> None:
    bundle = _bundle()
    changed_safety = replace(
        bundle.expected.safety,
        usb_latch=replace(bundle.expected.safety.usb_latch, sampled_at_utc=NOW - 11),
    )
    changed = replace(bundle.expected, safety=changed_safety)
    record = cr.build_nano3_fixture_contact_readiness(expected_bindings=changed)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(
            bundle,
            record_bytes=record,
            signature=READINESS_KEY.sign(record),
            expected_bindings=changed,
        )


def test_raw_safety_and_usb_latch_evidence_is_mandatory() -> None:
    bundle = _bundle()
    item = _object(bundle.safety)
    item["payload_sha256"] = _sha("forged-safety-payload")
    forged = _encode(item)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(
            bundle,
            safety_evidence_bytes=forged,
            safety_evidence_signature=SAFETY_KEY.sign(forged),
        )


def test_all_role_keys_must_be_independently_pinned_and_distinct() -> None:
    bundle = _bundle()
    alias = replace(
        bundle.expected,
        safety_key_authorization=bundle.expected.readiness_key_authorization,
    )
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(bundle, expected_bindings=alias)


def test_wrong_role_authorization_fails_even_with_valid_signature() -> None:
    bundle = _bundle()
    changed = replace(
        bundle.expected,
        safety_key_authorization=replace(
            bundle.expected.safety_key_authorization, role="contact-readiness-observer"
        ),
    )
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="role/purpose"):
        _verify(bundle, expected_bindings=changed)


@pytest.mark.parametrize(
    "raw",
    (
        b"{}\n",
        b'{"x":1,"x":2}\n',
        b'{"x":1.0}\n',
        b'{"x":NaN}\n',
        b"\xff\n",
        b'{"x":1}',
        b"[1]\n",
    ),
)
def test_malformed_noncanonical_inputs_fail_before_crypto(
    raw: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("cryptography reached")

    monkeypatch.setattr(cr.Ed25519PublicKey, "from_public_bytes", forbidden)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(record_bytes=raw)


def test_all_late_raw_evidence_is_parsed_and_bound_before_any_crypto(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bundle = _bundle()

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("cryptography reached before all raw evidence was parsed")

    monkeypatch.setattr(cr.Ed25519PublicKey, "from_public_bytes", forbidden)
    monkeypatch.setattr(cr, "_validate_ed25519_public_encoding", forbidden)
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        _verify(
            bundle,
            recovery_medium_evidence_bytes=(bundle.media[0], b"{}\n"),
        )


def test_unknown_keys_and_depth_bombs_fail_closed() -> None:
    root = _object(_bundle().record)
    root["unexpected"] = "value"
    with pytest.raises(cr.Nano3FixtureContactReadinessError):
        cr.parse_nano3_fixture_contact_readiness(_encode(root))
    nested: object = 0
    for _ in range(cr.NANO3_FIXTURE_CONTACT_MAX_JSON_DEPTH + 2):
        nested = [nested]
    with pytest.raises(cr.Nano3FixtureContactReadinessError, match="nesting"):
        cr.parse_nano3_fixture_contact_readiness(_encode({"x": nested}))


def test_records_are_canonical_deterministic_and_detached() -> None:
    first = _bundle()
    second = _bundle()
    assert first.record == second.record
    assert first.checkpoint == second.checkpoint
    assert first.safety == second.safety
    assert first.media == second.media
    assert "signature" not in _object(first.record)
    assert cr.canonical_nano3_fixture_contact_readiness_bytes(_object(first.record)) == first.record
