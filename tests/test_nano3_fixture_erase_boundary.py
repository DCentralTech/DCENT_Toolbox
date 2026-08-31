# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Adversarial tests for the blocked Nano 3 immediate pre-erase boundary v2."""

from __future__ import annotations

import hashlib
import json
import runpy
from dataclasses import dataclass, fields, replace
from pathlib import Path
from typing import Dict, Tuple, Union

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import k230_fingerprint as kf
from dcent_toolbox.core import k230_release_manifest_v6 as r6
from dcent_toolbox.core import nano3_global_consumption_v2 as gc
from dcent_toolbox.core import nano3_global_consumption_request_v2 as gr
from dcent_toolbox.core import nano3_deployment_permit_v3 as p3
from dcent_toolbox.core import nano3_fixture_contact_readiness as cr
from dcent_toolbox.core import nano3_fixture_erase_boundary as eb
from dcent_toolbox.core import nano3_fixture_first_usb as fu
from dcent_toolbox.core import nano3_fixture_fresh_safety as fs
from dcent_toolbox.core import nano3_fixture_live_usb_custody as lc
from dcent_toolbox.core import nano3_fixture_run_receipt_v2 as rr
from dcent_toolbox.core import nano3_production_qualification_v2 as q2
from dcent_toolbox.core import nano3_protected_coexistence_evidence_v2 as pe2
from dcent_toolbox.core import nano3_protected_coexistence_proof_v3 as pc3
from dcent_toolbox.core import nano3_recovery_set_binding as rsb


NOW = 2_000_000_000
VERIFY_AT = NOW + 2
ROOTFS_SIZE = 0x01800000
_CONTACT_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_contact_readiness.py"))
)
_contact_bundle = _CONTACT_TEST["_bundle"]
_contact_public = _CONTACT_TEST["_public"]
READINESS_KEY = _CONTACT_TEST["READINESS_KEY"]
CHECKPOINT_KEY = _CONTACT_TEST["CHECKPOINT_KEY"]
SAFETY_KEY = _CONTACT_TEST["SAFETY_KEY"]
PRIMARY_KEY = _CONTACT_TEST["PRIMARY_KEY"]
SECONDARY_KEY = _CONTACT_TEST["SECONDARY_KEY"]


def _sha(value: Union[bytes, str]) -> str:
    if isinstance(value, str):
        value = value.encode("ascii")
    return hashlib.sha256(value).hexdigest()


def _uuid(number: int) -> str:
    return f"00000000-0000-4000-8000-{number:012d}"


def _key(seed: int) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


def _public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _key_id(key: Ed25519PrivateKey) -> str:
    return "ed25519-sha256:" + _sha(_public(key))


def _mixed_order_encoding(seed: int) -> bytes:
    encoded_value = int.from_bytes(_public(_key(seed)), "little")
    sign = encoded_value >> 255
    y = encoded_value & ((1 << 255) - 1)
    y_squared = y * y % eb._ED25519_FIELD
    numerator = (y_squared - 1) % eb._ED25519_FIELD
    denominator = (eb._ED25519_D * y_squared + 1) % eb._ED25519_FIELD
    x_squared = numerator * pow(denominator, eb._ED25519_FIELD - 2, eb._ED25519_FIELD)
    x_squared %= eb._ED25519_FIELD
    x = pow(x_squared, (eb._ED25519_FIELD + 3) // 8, eb._ED25519_FIELD)
    if x * x % eb._ED25519_FIELD != x_squared:
        x = x * eb._ED25519_SQRT_M1 % eb._ED25519_FIELD
    if x & 1 != sign:
        x = eb._ED25519_FIELD - x
    mixed_x, mixed_y = eb._ed25519_add((x, y), (0, eb._ED25519_FIELD - 1))
    mixed_value = mixed_y | ((mixed_x & 1) << 255)
    return mixed_value.to_bytes(32, "little")


def _canonical(value: Dict[str, object]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def _object(raw: bytes) -> Dict[str, object]:
    value = json.loads(raw.decode("ascii"))
    assert isinstance(value, dict)
    return value


def _signed_expected(
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
) -> Tuple[bytes, bytes]:
    record = eb.build_nano3_fixture_erase_boundary(expected_bindings=expected)
    return record, _key(7).sign(record)


@dataclass
class BoundaryBundle:
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings
    record: bytes
    signature: bytes
    observer_public_key: bytes
    candidate: bytes
    rollback: bytes
    loader: bytes
    contact: eb.Nano3EraseBoundaryContactRawInputs
    first_usb: eb.Nano3EraseBoundaryFirstUsbRawInputs
    live_fingerprint: bytes
    predecessor: eb.Nano3EraseBoundaryCheckpointRawInput
    current: eb.Nano3EraseBoundaryCheckpointRawInput
    future: Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...]


def _future_inputs() -> Tuple[
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
    Tuple[eb.Nano3EraseBoundaryFutureReference, ...],
]:
    inputs = []
    references = []
    for index, (role, schema) in enumerate(eb.NANO3_FIXTURE_ERASE_BOUNDARY_REQUIRED_FUTURE_SCHEMAS):
        key = _key(20 + index)
        record = _canonical({"schema": schema})
        signature = key.sign(record)
        public_key = _public(key)
        inputs.append(eb.Nano3EraseBoundaryFutureRawInput(role, record, signature, public_key))
        references.append(
            eb.Nano3EraseBoundaryFutureReference(
                role=role,
                required_schema=schema,
                record_size_bytes=len(record),
                record_sha256=_sha(record),
                signature_size_bytes=len(signature),
                signature_sha256=_sha(signature),
                public_key_size_bytes=len(public_key),
                public_key_sha256=_sha(public_key),
            )
        )
    return tuple(inputs), tuple(references)


def _fingerprint() -> Tuple[
    fu.Nano3FirstUsbFingerprintProjection,
    eb.Nano3EraseBoundaryFingerprintProjection,
    bytes,
]:
    profile = kf.K230_FINGERPRINT_PROFILES["nano3"]
    revision = profile.accepted_revisions[0]
    hashes = dict(revision.window_sha256)
    first = fu.Nano3FirstUsbFingerprintProjection(
        schema=kf.FINGERPRINT_SCHEMA,
        model=profile.model,
        profile_revision=profile.profile_revision,
        verdict="accepted_stock_revision",
        accepted_revision=revision.key,
        fingerprint_sha256="0" * 64,
        capacity=profile.capacity,
        block_size=profile.block_sizes[0],
        erase_size=profile.erase_sizes[0],
        media_type=3,
        bytes_read=sum(item.size for item in profile.windows),
        windows=tuple(
            fu.Nano3FirstUsbFingerprintWindow(item.name, item.offset, item.size, hashes[item.name])
            for item in profile.windows
        ),
    )
    first = replace(first, fingerprint_sha256=fu.compute_k230_fingerprint_projection_sha256(first))
    projection = eb.Nano3EraseBoundaryFingerprintProjection(
        schema=first.schema,
        model=first.model,
        display_name=profile.display_name,
        profile_revision=first.profile_revision,
        verdict=first.verdict,
        accepted=True,
        accepted_revision=first.accepted_revision,
        fingerprint_sha256=first.fingerprint_sha256,
        capacity=first.capacity,
        block_size=first.block_size,
        erase_size=first.erase_size,
        media_type=first.media_type,
        bytes_read=first.bytes_read,
        windows=tuple(
            eb.Nano3EraseBoundaryFingerprintWindow(item.name, item.offset, item.size, item.sha256)
            for item in first.windows
        ),
        read_only=True,
        persistent_media_mutated=False,
    )
    raw = eb.canonical_nano3_k230_live_fingerprint_bytes(projection)
    return first, projection, raw


def _checkpoint(
    *,
    expected: cr.Nano3FixtureContactReadinessExpectedBindings,
    checkpoint_id: str,
    predecessor_counter: int,
    committed_at_utc: int,
) -> eb.Nano3EraseBoundaryCheckpointRawInput:
    value = cr.Nano3FixtureContactDurableCheckpoint(
        schema=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA,
        domain=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA,
        role=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
        purpose=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
        checkpoint_id=checkpoint_id,
        session=expected.session,
        fixture_asset_id=expected.fixture.fixture_asset_id,
        controller_asset_id=expected.fixture.controller_asset_id,
        fixture_key_id=expected.fixture.fixture_key_id,
        counter_domain=expected.counter.counter_domain,
        predecessor_counter=predecessor_counter,
        committed_at_utc=committed_at_utc,
        outcome="fixture-claimed-durable-log-committed",
        signer=cr.Nano3FixtureContactSigner(
            algorithm="ed25519",
            fixture_key_id=_key_id(CHECKPOINT_KEY),
            role=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
            purpose=cr.NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
            signature_format="detached-raw-64",
        ),
    )
    raw = cr.build_nano3_fixture_contact_checkpoint(checkpoint=value)
    return eb.Nano3EraseBoundaryCheckpointRawInput(
        raw, CHECKPOINT_KEY.sign(raw), _public(CHECKPOINT_KEY)
    )


def _make_bundle() -> BoundaryBundle:
    candidate = b"A" * ROOTFS_SIZE + b"B" * ROOTFS_SIZE
    rollback = b"factory-rollback-image-v1" * 64
    loader = (
        Path(eb.__file__).resolve().parents[1] / "_loaders" / "loader_spi_nand.bin"
    ).read_bytes()
    assert len(loader) == eb.NANO3_FIXTURE_ERASE_BOUNDARY_LOADER_SIZE_BYTES
    assert _sha(loader) == kf.TRUSTED_READ_LBA_LOADER_SHA256

    future_inputs, future_references = _future_inputs()
    future_by_role = {item.role: item for item in future_references}
    held_contact = _contact_bundle()
    contact_expected = replace(
        held_contact.expected,
        release=cr.Nano3FixtureContactReleaseBindings(
            release_manifest_sha256=future_by_role["release-manifest"].record_sha256,
            image_sha256=_sha(candidate),
            rollback_sha256=_sha(rollback),
            loader_sha256=_sha(loader),
            qualification_record_sha256=(future_by_role["production-qualification"].record_sha256),
            protected_evidence_sha256=(
                future_by_role["protected-coexistence-evidence"].record_sha256
            ),
            fixture_run_receipt_sha256=(
                future_by_role["fixture-run-receipt"].record_sha256
            ),
            protected_proof_sha256=(future_by_role["protected-coexistence-proof"].record_sha256),
            permit_sha256=future_by_role["deployment-permit"].record_sha256,
            permit_nonce=held_contact.expected.release.permit_nonce,
        ),
    )
    contact_record = cr.build_nano3_fixture_contact_readiness(expected_bindings=contact_expected)
    contact_raw = eb.Nano3EraseBoundaryContactRawInputs(
        record_bytes=contact_record,
        signature=READINESS_KEY.sign(contact_record),
        public_key=_contact_public(READINESS_KEY),
        expected_bindings=contact_expected,
        predecessor_checkpoint_bytes=held_contact.checkpoint,
        predecessor_checkpoint_signature=held_contact.checkpoint_signature,
        predecessor_checkpoint_public_key=_contact_public(CHECKPOINT_KEY),
        safety_evidence_bytes=held_contact.safety,
        safety_evidence_signature=held_contact.safety_signature,
        safety_evidence_public_key=_contact_public(SAFETY_KEY),
        recovery_set_binding_bytes=held_contact.recovery_set,
        recovery_medium_evidence_bytes=held_contact.media,
        recovery_medium_evidence_signatures=held_contact.media_signatures,
        recovery_medium_evidence_public_keys=(
            _contact_public(PRIMARY_KEY),
            _contact_public(SECONDARY_KEY),
        ),
    )

    first_fp, boundary_fp, live_raw = _fingerprint()
    first_key = _key(6)
    first_fixture = fu.Nano3FirstUsbFixtureIdentity(
        fixture_id=contact_expected.fixture.fixture_asset_id,
        fixture_hardware_revision="fixture-hw-r1",
        fixture_firmware_sha256=contact_expected.fixture.fixture_firmware_sha256,
        station_id=contact_expected.fixture.station_asset_id,
        station_firmware_sha256=contact_expected.fixture.station_firmware_sha256,
        controller_id=contact_expected.fixture.controller_asset_id,
        controller_firmware_sha256=contact_expected.fixture.controller_firmware_sha256,
        fixture_key_id=_key_id(first_key),
    )
    first_target = fu.Nano3FirstUsbTargetIdentity(
        model="nano3",
        profile_revision=first_fp.profile_revision,
        hardware_revision="nano3-hw-label-r1",
        operator_asset_id=contact_expected.target.fixture_label_id,
        manufacturer="Canaan",
        manufacturer_evidence_method=fu.NANO3_FIXTURE_FIRST_USB_MANUFACTURER_EVIDENCE_METHOD,
        manufacturer_evidence_sha256=_sha("manufacturer-label-evidence"),
        identity_origin=fu.NANO3_FIXTURE_FIRST_USB_IDENTITY_ORIGIN,
        identity_assurance=fu.NANO3_FIXTURE_FIRST_USB_IDENTITY_ASSURANCE,
        device_identity_method=fu.NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_METHOD,
        device_identity_preimage_scope=(fu.NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_PREIMAGE_SCOPE),
        device_identity_digest="0" * 64,
    )
    first_target = replace(
        first_target,
        device_identity_digest=fu.compute_nano3_fixture_label_correlation_sha256(
            first_fixture, first_target
        ),
    )
    recovery_set_sha = rsb.nano3_recovery_set_binding_sha256(held_contact.recovery_set)
    first_expected = fu.Nano3FixtureFirstUsbExpectedBindings(
        observation_id=_uuid(80),
        session=fu.Nano3FirstUsbSession(
            contact_expected.session.session_id, contact_expected.session.host_challenge
        ),
        fixture=first_fixture,
        target=first_target,
        usb=fu.Nano3FirstUsbTopology(
            vid=0x29F1,
            pid=0x0230,
            bus=1,
            port_numbers=(2, 3),
            loader_sha256=_sha(loader),
        ),
        bindings=fu.Nano3FirstUsbReleaseBindings(
            manifest_sha256=future_by_role["release-manifest"].record_sha256,
            image_sha256=_sha(candidate),
            rollback_sha256=_sha(rollback),
            recovery_set_binding_sha256=recovery_set_sha,
            permit_sha256=future_by_role["deployment-permit"].record_sha256,
            operation_nonce=contact_expected.release.permit_nonce,
            contact_readiness_sha256=_sha(contact_record),
        ),
        fingerprint=first_fp,
        counter=fu.Nano3FirstUsbCounter(
            counter_domain=contact_expected.counter.counter_domain,
            predecessor_counter=contact_expected.counter.current_counter,
            observation_counter=contact_expected.counter.current_counter + 1,
        ),
        timing=fu.Nano3FirstUsbTiming(NOW - 1, NOW, NOW + 10),
    )
    first_record = fu.canonical_nano3_fixture_first_usb_observation_bytes(
        fu._observation_projection(first_expected)
    )
    first_raw = eb.Nano3EraseBoundaryFirstUsbRawInputs(
        first_record, first_key.sign(first_record), _public(first_key), first_expected
    )

    fingerprint = eb.Nano3EraseBoundaryFingerprintEvidence(
        raw_record_size_bytes=len(live_raw),
        raw_record_sha256=_sha(live_raw),
        observed_at_utc=NOW + 1,
        projection=boundary_fp,
    )
    predecessor = _checkpoint(
        expected=contact_expected,
        checkpoint_id=_uuid(81),
        predecessor_counter=first_expected.counter.observation_counter,
        committed_at_utc=NOW + 1,
    )
    current = _checkpoint(
        expected=contact_expected,
        checkpoint_id=_uuid(82),
        predecessor_counter=first_expected.counter.observation_counter + 1,
        committed_at_utc=VERIFY_AT,
    )

    observer_key = _key(7)
    observer = eb.Nano3EraseBoundaryObserverAuthorization(
        role=eb.NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_ROLE,
        purpose=eb.NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_PURPOSE,
        key_id=_key_id(observer_key),
        public_key_sha256=_sha(_public(observer_key)),
    )
    trust = eb.Nano3EraseBoundaryTrustProfile(
        profile_id="nano3-fixture-erase-trust-v2",
        revision="r1",
        fixture_id=contact_expected.fixture.fixture_asset_id,
        fixture_firmware_sha256=contact_expected.fixture.fixture_firmware_sha256,
        station_id=contact_expected.fixture.station_asset_id,
        station_firmware_sha256=contact_expected.fixture.station_firmware_sha256,
        controller_id=contact_expected.fixture.controller_asset_id,
        controller_firmware_sha256=contact_expected.fixture.controller_firmware_sha256,
        observer=observer,
        role_key_bindings_sha256=eb._role_key_bindings_sha256(
            contact_expected, _sha(_public(first_key)), observer, future_references
        ),
        trust_profile_sha256="0" * 64,
    )
    trust = replace(
        trust,
        trust_profile_sha256=eb.compute_nano3_fixture_erase_boundary_trust_profile_sha256(trust),
    )
    session = eb.Nano3EraseBoundarySession(
        session_id=contact_expected.session.session_id,
        campaign_id=contact_expected.session.campaign_id,
        host_challenge=contact_expected.session.host_challenge,
        operation_nonce=contact_expected.release.permit_nonce,
    )
    identity = eb.Nano3EraseBoundaryIdentity(
        scope=eb.NANO3_FIXTURE_ERASE_BOUNDARY_IDENTITY_SCOPE,
        target_profile=contact_expected.target.target_profile,
        fixture_label_id=contact_expected.target.fixture_label_id,
        contact_label_correlation_sha256=(contact_expected.target.fixture_label_correlation_sha256),
        operator_asset_id=first_target.operator_asset_id,
        first_usb_label_correlation_sha256=first_target.device_identity_digest,
        hardware_revision=first_target.hardware_revision,
        manufacturer=first_target.manufacturer.lower(),
        manufacturer_evidence_sha256=first_target.manufacturer_evidence_sha256,
    )
    qualification_measurement_key = _key(36)
    qualification_safety_key = _key(22)
    qualification_expected = q2.Nano3ProductionQualificationV2ExpectedBindings(
        qualification_id=_uuid(90),
        record_generation=2,
        trust=q2.Nano3QualificationV2Trust(
            trust.trust_profile_sha256,
            _key_id(qualification_safety_key),
            _key_id(qualification_measurement_key),
        ),
        target=q2.Nano3QualificationV2Target(
            identity.manufacturer,
            fingerprint.projection.model,
            identity.target_profile,
            identity.hardware_revision,
        ),
        power_chain=q2.Nano3QualificationV2PowerChain(
            trust.fixture_id,
            trust.station_id,
            trust.controller_id,
            trust.controller_firmware_sha256,
            "charger-r3-a",
            _sha("charger-identity"),
            "cable-r3-a",
            _sha("cable-identity"),
        ),
        operating_envelope=q2.Nano3QualificationV2OperatingEnvelope(
            1_500,
            90_000,
            110_000,
            1_000,
        ),
        measurement=q2.Nano3QualificationV2MeasurementSummary(
            q2.NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_SCHEMA,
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
            q2.NANO3_PRODUCTION_QUALIFICATION_V2_TOPOLOGY,
            1_200,
            80,
            250,
            300,
            1_100,
            20_000,
            12_000,
            140_000,
            125_000,
            NOW - 100,
        ),
        approval=q2.Nano3QualificationV2Approval(
            q2.NANO3_PRODUCTION_QUALIFICATION_V2_SCOPE,
            True,
            NOW - 50,
            NOW + 3_600,
        ),
    )
    qualification_measurement = (
        q2.canonical_nano3_production_qualification_v2_measurement_bytes(
            qualification_expected.measurement
        )
    )
    qualification_record = q2.build_nano3_production_qualification_v2(
        expected_bindings=qualification_expected,
        measurement_signature=qualification_measurement_key.sign(
            qualification_measurement
        ),
        measurement_public_key=_public(qualification_measurement_key),
    )
    qualification_signature = qualification_safety_key.sign(qualification_record)
    qualification_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "production-qualification"
    )
    qualification_input = eb.Nano3EraseBoundaryFutureRawInput(
        "production-qualification",
        qualification_record,
        qualification_signature,
        _public(qualification_safety_key),
        qualification_expected,
    )
    qualification_reference = eb.Nano3EraseBoundaryFutureReference(
        "production-qualification",
        q2.NANO3_PRODUCTION_QUALIFICATION_V2_SCHEMA,
        len(qualification_record),
        _sha(qualification_record),
        len(qualification_signature),
        _sha(qualification_signature),
        len(_public(qualification_safety_key)),
        _sha(_public(qualification_safety_key)),
    )
    future_inputs = tuple(
        qualification_input if index == qualification_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        qualification_reference if index == qualification_index else item
        for index, item in enumerate(future_references)
    )
    future_by_role = {item.role: item for item in future_references}

    contact_expected = replace(
        contact_expected,
        release=replace(
            contact_expected.release,
            qualification_record_sha256=qualification_reference.record_sha256,
        ),
    )
    contact_record = cr.build_nano3_fixture_contact_readiness(
        expected_bindings=contact_expected
    )
    contact_raw = replace(
        contact_raw,
        record_bytes=contact_record,
        signature=READINESS_KEY.sign(contact_record),
        expected_bindings=contact_expected,
    )
    first_expected = replace(
        first_expected,
        bindings=replace(
            first_expected.bindings,
            contact_readiness_sha256=_sha(contact_record),
        ),
    )
    first_record = fu.canonical_nano3_fixture_first_usb_observation_bytes(
        fu._observation_projection(first_expected)
    )
    first_raw = replace(
        first_raw,
        record_bytes=first_record,
        signature=first_key.sign(first_record),
        expected_bindings=first_expected,
    )
    artifacts = (
        eb.Nano3EraseBoundaryArtifact("candidate-image", len(candidate), _sha(candidate)),
        eb.Nano3EraseBoundaryArtifact("rollback-image", len(rollback), _sha(rollback)),
        eb.Nano3EraseBoundaryArtifact("loader", len(loader), _sha(loader)),
    )
    writes = (
        eb.Nano3EraseBoundaryWrite(
            0,
            "rootfs_2",
            0x02C00000,
            ROOTFS_SIZE,
            0,
            _sha(candidate[:ROOTFS_SIZE]),
            artifacts[0].sha256,
        ),
        eb.Nano3EraseBoundaryWrite(
            1,
            "rootfs_1",
            0x01400000,
            ROOTFS_SIZE,
            ROOTFS_SIZE,
            _sha(candidate[ROOTFS_SIZE:]),
            artifacts[0].sha256,
        ),
    )
    plan = eb.Nano3EraseBoundaryPlan(
        profile=eb.NANO3_FIXTURE_ERASE_BOUNDARY_PLAN_PROFILE,
        writes=writes,
        preserves=(
            eb.Nano3EraseBoundaryRange(0, "factory-boot-chain", 0, 0x01400000),
            eb.Nano3EraseBoundaryRange(1, "factory-app-slots", 0x04400000, 0x02000000),
            eb.Nano3EraseBoundaryRange(2, "persistent-data", 0x06400000, 0x01C00000),
        ),
        erases=(
            eb.Nano3EraseBoundaryRange(0, "erase-rootfs_2", 0x02C00000, ROOTFS_SIZE),
            eb.Nano3EraseBoundaryRange(1, "erase-rootfs_1", 0x01400000, ROOTFS_SIZE),
        ),
        plan_sha256="0" * 64,
    )
    plan = replace(
        plan,
        plan_sha256=eb.compute_nano3_fixture_erase_boundary_plan_sha256(plan),
    )

    protected_evidence_key = _key(23)
    protected_run_key = _key(24)
    protected_safety_key = _key(25)
    protected_items: Tuple[pe2.Nano3ProtectedEvidenceV2Item, ...] = (
        pe2.Nano3ProtectedEvidenceV2BootIdentity(
            pe2.NANO3_PROTECTED_EVIDENCE_V2_ITEM_SCHEMA,
            "boot-identity",
            _uuid(97),
            _uuid(93),
            NOW - 800,
            "5.10.4-k230-dcent",
            "rootfs_1",
        ),
        pe2.Nano3ProtectedEvidenceV2MiningShareWindow(
            pe2.NANO3_PROTECTED_EVIDENCE_V2_ITEM_SCHEMA,
            "mining-share-window",
            _uuid(98),
            NOW - 700,
            NOW - 100,
            3,
            0,
            0,
            4_000_000_000_000,
        ),
        pe2.Nano3ProtectedEvidenceV2PayoutValidation(
            pe2.NANO3_PROTECTED_EVIDENCE_V2_ITEM_SCHEMA,
            "payout-address-validation",
            _uuid(99),
            NOW - 600,
            "configured-payout-descriptor-sha256",
            _sha("payout-descriptor-without-secret"),
            True,
        ),
        pe2.Nano3ProtectedEvidenceV2PostHashSsh(
            pe2.NANO3_PROTECTED_EVIDENCE_V2_ITEM_SCHEMA,
            "post-hash-ssh-management",
            _uuid(100),
            NOW - 99,
            True,
        ),
        pe2.Nano3ProtectedEvidenceV2StockRuntime(
            pe2.NANO3_PROTECTED_EVIDENCE_V2_ITEM_SCHEMA,
            "stock-btcminer-runtime",
            _uuid(101),
            NOW - 750,
            _sha("btcminer-executable"),
            "root",
            True,
            True,
        ),
        pe2.Nano3ProtectedEvidenceV2ThermalFan(
            pe2.NANO3_PROTECTED_EVIDENCE_V2_ITEM_SCHEMA,
            "thermal-fan-snapshot",
            _uuid(102),
            NOW - 99,
            2_200,
            70_000,
            85_000,
        ),
    )
    protected_manifest = pe2.build_nano3_protected_evidence_v2_manifest(
        bundle_id=_uuid(96),
        items=protected_items,
    )
    protected_item_sha256 = {
        item.evidence_type: item.sha256 for item in protected_manifest.items
    }
    protected_run = pc3.Nano3ProtectedV3RunSummary(
        pc3.NANO3_PROTECTED_COEXISTENCE_RUN_SUMMARY_V2_SCHEMA,
        "nano3-fixture-run-v2",
        40,
        41,
        _uuid(93),
        "5.10.4-k230-dcent",
        "rootfs_1",
        _sha("btcminer-executable"),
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
        _sha(pe2.canonical_nano3_protected_evidence_v2_manifest_bytes(protected_manifest)),
        protected_item_sha256["boot-identity"],
        protected_item_sha256["mining-share-window"],
        protected_item_sha256["payout-address-validation"],
        protected_item_sha256["post-hash-ssh-management"],
        protected_item_sha256["stock-btcminer-runtime"],
        protected_item_sha256["thermal-fan-snapshot"],
        pc3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_OUTCOME,
        True,
    )
    protected_target = pc3.Nano3ProtectedV3Target(
        identity.manufacturer,
        fingerprint.projection.model,
        identity.target_profile,
        identity.hardware_revision,
        identity.operator_asset_id,
        identity.manufacturer_evidence_sha256,
        fingerprint.projection.fingerprint_sha256,
    )
    protected_fixture = pc3.Nano3ProtectedV3Fixture(
        trust.fixture_id,
        trust.station_id,
        trust.controller_id,
        trust.controller_firmware_sha256,
        qualification_expected.power_chain.charger_asset_id,
        qualification_expected.power_chain.charger_identity_sha256,
        qualification_expected.power_chain.cable_asset_id,
        qualification_expected.power_chain.cable_identity_sha256,
    )
    protected_release = rr.Nano3FixtureRunReceiptV2Release(
        _sha("predecessor-release-manifest-v5"),
        _sha("predecessor-deployment-permit-v2"),
        qualification_reference.record_sha256,
        artifacts[0].sha256,
    )
    protected_session = rr.Nano3FixtureRunReceiptV2Session(
        session.session_id,
        session.campaign_id,
        session.host_challenge,
        session.operation_nonce,
    )
    protected_evidence_expected = pe2.Nano3ProtectedEvidenceV2ExpectedBindings(
        _uuid(96),
        pe2.Nano3ProtectedEvidenceV2Trust(
            trust.trust_profile_sha256,
            _key_id(protected_evidence_key),
        ),
        protected_release,
        protected_target,
        protected_fixture,
        protected_session,
        protected_run,
        *protected_items,
        protected_manifest,
    )
    protected_evidence_record = pe2.build_nano3_protected_evidence_v2(
        expected_bindings=protected_evidence_expected
    )
    protected_evidence_signature = protected_evidence_key.sign(
        protected_evidence_record
    )
    protected_evidence_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "protected-coexistence-evidence"
    )
    protected_evidence_input = eb.Nano3EraseBoundaryFutureRawInput(
        "protected-coexistence-evidence",
        protected_evidence_record,
        protected_evidence_signature,
        _public(protected_evidence_key),
        protected_evidence_expected,
    )
    protected_evidence_reference = eb.Nano3EraseBoundaryFutureReference(
        "protected-coexistence-evidence",
        pe2.NANO3_PROTECTED_EVIDENCE_V2_SCHEMA,
        len(protected_evidence_record),
        _sha(protected_evidence_record),
        len(protected_evidence_signature),
        _sha(protected_evidence_signature),
        len(_public(protected_evidence_key)),
        _sha(_public(protected_evidence_key)),
    )
    future_inputs = tuple(
        protected_evidence_input if index == protected_evidence_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        protected_evidence_reference if index == protected_evidence_index else item
        for index, item in enumerate(future_references)
    )
    run_receipt_expected = rr.Nano3FixtureRunReceiptV2ExpectedBindings(
        _uuid(95),
        rr.Nano3FixtureRunReceiptV2Trust(
            trust.trust_profile_sha256,
            _key_id(protected_run_key),
        ),
        protected_release,
        protected_target,
        protected_fixture,
        protected_session,
        protected_run,
        rr.Nano3FixtureRunReceiptV2Commit(
            protected_run.counter_domain,
            protected_run.predecessor_counter,
            protected_run.receipt_counter,
            protected_run.observation_ended_at_utc + 1,
            True,
            True,
            rr.NANO3_FIXTURE_RUN_RECEIPT_V2_OUTCOME,
        ),
    )
    run_receipt_record = rr.build_nano3_fixture_run_receipt_v2(
        expected_bindings=run_receipt_expected
    )
    run_receipt_signature = protected_run_key.sign(run_receipt_record)
    run_receipt_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "fixture-run-receipt"
    )
    run_receipt_input = eb.Nano3EraseBoundaryFutureRawInput(
        "fixture-run-receipt",
        run_receipt_record,
        run_receipt_signature,
        _public(protected_run_key),
        run_receipt_expected,
    )
    run_receipt_reference = eb.Nano3EraseBoundaryFutureReference(
        "fixture-run-receipt",
        rr.NANO3_FIXTURE_RUN_RECEIPT_V2_SCHEMA,
        len(run_receipt_record),
        _sha(run_receipt_record),
        len(run_receipt_signature),
        _sha(run_receipt_signature),
        len(_public(protected_run_key)),
        _sha(_public(protected_run_key)),
    )
    future_inputs = tuple(
        run_receipt_input if index == run_receipt_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        run_receipt_reference if index == run_receipt_index else item
        for index, item in enumerate(future_references)
    )
    protected_expected = pc3.Nano3ProtectedCoexistenceProofV3ExpectedBindings(
        _uuid(94),
        pc3.Nano3ProtectedV3Trust(
            trust.trust_profile_sha256,
            _key_id(protected_safety_key),
            _key_id(protected_run_key),
        ),
        pc3.Nano3ProtectedV3Promotion(
            _sha("predecessor-release-manifest-v5"),
            _sha("predecessor-deployment-permit-v2"),
            qualification_reference.record_sha256,
            artifacts[0].sha256,
            run_receipt_reference.record_sha256,
        ),
        protected_target,
        protected_fixture,
        protected_run,
        pc3.Nano3ProtectedV3Approval(
            pc3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCOPE,
            True,
            NOW - 50,
            NOW + 3_600,
        ),
    )
    protected_run_bytes = (
        pc3.canonical_nano3_protected_coexistence_run_summary_v2_bytes(
            protected_run
        )
    )
    protected_record = pc3.build_nano3_protected_coexistence_proof_v3(
        expected_bindings=protected_expected,
        run_signature=protected_run_key.sign(protected_run_bytes),
        run_public_key=_public(protected_run_key),
    )
    protected_signature = protected_safety_key.sign(protected_record)
    protected_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "protected-coexistence-proof"
    )
    protected_input = eb.Nano3EraseBoundaryFutureRawInput(
        "protected-coexistence-proof",
        protected_record,
        protected_signature,
        _public(protected_safety_key),
        protected_expected,
    )
    protected_reference = eb.Nano3EraseBoundaryFutureReference(
        "protected-coexistence-proof",
        pc3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCHEMA,
        len(protected_record),
        _sha(protected_record),
        len(protected_signature),
        _sha(protected_signature),
        len(_public(protected_safety_key)),
        _sha(_public(protected_safety_key)),
    )
    future_inputs = tuple(
        protected_input if index == protected_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        protected_reference if index == protected_index else item
        for index, item in enumerate(future_references)
    )
    future_by_role = {item.role: item for item in future_references}
    contact_expected = replace(
        contact_expected,
        release=replace(
            contact_expected.release,
            protected_evidence_sha256=protected_evidence_reference.record_sha256,
            fixture_run_receipt_sha256=run_receipt_reference.record_sha256,
            protected_proof_sha256=protected_reference.record_sha256,
        ),
    )

    release_key = _key(20)
    qualification_measurement_sha256 = _sha(
        q2.canonical_nano3_production_qualification_v2_measurement_bytes(
            qualification_expected.measurement
        )
    )
    release_expected = r6.K230ReleaseManifestV6ExpectedBindings(
        release_id=_uuid(91),
        generation=2,
        phase=r6.K230_RELEASE_MANIFEST_V6_PHASE,
        trust=r6.K230ReleaseV6Trust(
            trust.trust_profile_sha256,
            _key_id(release_key),
        ),
        target=r6.K230ReleaseV6Target(
            identity.manufacturer,
            fingerprint.projection.model,
            identity.target_profile,
            identity.hardware_revision,
            identity.operator_asset_id,
            identity.manufacturer_evidence_sha256,
            fingerprint.projection.fingerprint_sha256,
        ),
        artifacts=r6.K230ReleaseV6Artifacts(
            artifacts[0].size_bytes,
            artifacts[0].sha256,
            artifacts[1].size_bytes,
            artifacts[1].sha256,
            artifacts[2].size_bytes,
            artifacts[2].sha256,
            recovery_set_sha,
        ),
        physical_evidence=r6.K230ReleaseV6PhysicalEvidence(
            future_by_role["production-qualification"].record_sha256,
            future_by_role["protected-coexistence-proof"].record_sha256,
            qualification_measurement_sha256,
            qualification_expected.measurement.measurement_record_sha256,
            qualification_expected.measurement.acquisition_envelope_sha256,
            qualification_expected.measurement.cutoff_trace_set_sha256,
            qualification_expected.measurement.fault_matrix_sha256,
            qualification_expected.measurement.calibration_manifest_sha256,
            qualification_expected.measurement.charger_qualification_sha256,
            qualification_expected.measurement.cable_qualification_sha256,
            qualification_expected.measurement.thermal_soak_sha256,
            qualification_expected.measurement.factory_restore_sha256,
            qualification_expected.measurement.evidence_manifest_sha256,
        ),
        execution=r6.K230ReleaseV6Execution(
            plan.profile,
            plan.plan_sha256,
            r6.K230_RELEASE_MANIFEST_V6_WRITE_ORDER,
            r6.K230_RELEASE_MANIFEST_V6_DATA_POLICY,
        ),
        promotion=r6.K230ReleaseV6Promotion(
            1,
            _sha("predecessor-release-manifest-v5"),
            _sha("predecessor-deployment-permit-v2"),
            run_receipt_reference.record_sha256,
        ),
        approval=r6.K230ReleaseV6Approval(
            r6.K230_RELEASE_MANIFEST_V6_SCOPE,
            True,
            NOW - 50,
            NOW + 3_600,
        ),
    )
    release_record = r6.build_k230_release_manifest_v6(
        expected_bindings=release_expected
    )
    release_signature = release_key.sign(release_record)
    release_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "release-manifest"
    )
    release_input = eb.Nano3EraseBoundaryFutureRawInput(
        "release-manifest",
        release_record,
        release_signature,
        _public(release_key),
        release_expected,
    )
    release_reference = eb.Nano3EraseBoundaryFutureReference(
        "release-manifest",
        r6.K230_RELEASE_MANIFEST_V6_SCHEMA,
        len(release_record),
        _sha(release_record),
        len(release_signature),
        _sha(release_signature),
        len(_public(release_key)),
        _sha(_public(release_key)),
    )
    future_inputs = tuple(
        release_input if index == release_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        release_reference if index == release_index else item
        for index, item in enumerate(future_references)
    )
    future_by_role = {item.role: item for item in future_references}

    permit_key = _key(21)
    permit_expected = p3.Nano3DeploymentPermitV3ExpectedBindings(
        _uuid(92),
        p3.Nano3PermitV3Trust(trust.trust_profile_sha256, _key_id(permit_key)),
        p3.Nano3PermitV3Release(
            release_reference.record_sha256,
            artifacts[0].sha256,
            artifacts[1].sha256,
            artifacts[2].sha256,
            future_by_role["production-qualification"].record_sha256,
            future_by_role["protected-coexistence-proof"].record_sha256,
        ),
        p3.Nano3PermitV3Target(
            identity.manufacturer,
            fingerprint.projection.model,
            identity.target_profile,
            identity.hardware_revision,
            identity.operator_asset_id,
            identity.manufacturer_evidence_sha256,
            fingerprint.projection.fingerprint_sha256,
        ),
        p3.Nano3PermitV3Fixture(
            trust.fixture_id,
            trust.station_id,
            trust.controller_id,
            trust.controller_firmware_sha256,
            qualification_expected.power_chain.charger_asset_id,
            qualification_expected.power_chain.charger_identity_sha256,
            qualification_expected.power_chain.cable_asset_id,
            qualification_expected.power_chain.cable_identity_sha256,
        ),
        p3.Nano3PermitV3Session(
            session.session_id,
            session.campaign_id,
            session.host_challenge,
            session.operation_nonce,
        ),
        p3.Nano3PermitV3RecoveryCounter(
            recovery_set_sha,
            contact_expected.counter.counter_domain,
            first_expected.counter.observation_counter,
            first_expected.counter.observation_counter + 1,
        ),
        p3.Nano3PermitV3Preflight(
            True, True, True, True, True, True, True, True, True
        ),
        p3.Nano3PermitV3Validity(NOW - 10, VERIFY_AT + 300),
        p3.Nano3PermitV3Approval(
            p3.NANO3_DEPLOYMENT_PERMIT_V3_AUTHORIZATION_CLASS, True
        ),
    )
    permit_record = p3.build_nano3_deployment_permit_v3(
        expected_bindings=permit_expected
    )
    permit_signature = permit_key.sign(permit_record)
    permit_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "deployment-permit"
    )
    permit_input = eb.Nano3EraseBoundaryFutureRawInput(
        "deployment-permit",
        permit_record,
        permit_signature,
        _public(permit_key),
        permit_expected,
    )
    permit_reference = eb.Nano3EraseBoundaryFutureReference(
        "deployment-permit",
        p3.NANO3_DEPLOYMENT_PERMIT_V3_SCHEMA,
        len(permit_record),
        _sha(permit_record),
        len(permit_signature),
        _sha(permit_signature),
        len(_public(permit_key)),
        _sha(_public(permit_key)),
    )
    future_inputs = tuple(
        permit_input if index == permit_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        permit_reference if index == permit_index else item
        for index, item in enumerate(future_references)
    )
    future_by_role = {item.role: item for item in future_references}

    contact_expected = replace(
        contact_expected,
        release=replace(
            contact_expected.release,
            release_manifest_sha256=release_reference.record_sha256,
            permit_sha256=permit_reference.record_sha256,
        ),
    )
    contact_record = cr.build_nano3_fixture_contact_readiness(
        expected_bindings=contact_expected
    )
    contact_raw = replace(
        contact_raw,
        record_bytes=contact_record,
        signature=READINESS_KEY.sign(contact_record),
        expected_bindings=contact_expected,
    )
    first_expected = replace(
        first_expected,
        bindings=replace(
            first_expected.bindings,
            manifest_sha256=release_reference.record_sha256,
            permit_sha256=permit_reference.record_sha256,
            contact_readiness_sha256=_sha(contact_record),
        ),
    )
    first_record = fu.canonical_nano3_fixture_first_usb_observation_bytes(
        fu._observation_projection(first_expected)
    )
    first_raw = replace(
        first_raw,
        record_bytes=first_record,
        signature=first_key.sign(first_record),
        expected_bindings=first_expected,
    )
    fresh_safety = future_by_role["fresh-safety-acquisition"]
    parsed_contact = cr.parse_nano3_fixture_contact_readiness(contact_record)
    safety = eb.Nano3EraseBoundarySafetyReference(
        contact_readiness_sha256=_sha(contact_record),
        contact_safety_evidence_sha256=_sha(held_contact.safety),
        contact_observed_at_utc=contact_expected.validity.observed_at_utc,
        contact_latest_policy_acquisition_at_utc=eb._latest_safety_acquisition(parsed_contact),
        fresh_safety_acquisition_sha256=fresh_safety.record_sha256,
        fresh_safety_acquired_at_utc=NOW + 1,
        threshold_acquisition_profile_sha256=(
            contact_expected.safety.threshold_acquisition_profile_sha256
        ),
        anti_swap_binding_sha256=contact_expected.safety.anti_swap_binding_sha256,
    )
    recovery_set = rsb.parse_nano3_recovery_set_binding(held_contact.recovery_set)
    evidence = eb.Nano3EraseBoundaryEvidence(
        first_usb_sha256=_sha(first_record),
        recovery_set_raw_sha256=_sha(held_contact.recovery_set),
        recovery_set_binding_sha256=recovery_set_sha,
        recovery_capsule_sha256=recovery_set.capsule_sha256,
    )
    usb = eb.Nano3EraseBoundaryUsb(
        vid=first_expected.usb.vid,
        pid=first_expected.usb.pid,
        bus=first_expected.usb.bus,
        port_numbers=first_expected.usb.port_numbers,
        loader_sha256=first_expected.usb.loader_sha256,
        custody_session_id=session.session_id,
        custody_controller_id=trust.controller_id,
        custody_label=eb.NANO3_FIXTURE_ERASE_BOUNDARY_CUSTODY_LABEL,
        topology_binding_sha256="0" * 64,
    )
    usb = replace(
        usb,
        topology_binding_sha256=eb.compute_nano3_fixture_erase_boundary_topology_sha256(
            usb, session, evidence.first_usb_sha256, fingerprint
        ),
    )
    fresh_measurement_key = _key(35)
    fresh_acquisition_key = _key(28)
    fresh_expected = fs.Nano3FixtureFreshSafetyExpectedBindings(
        acquisition_id=_uuid(85),
        trust=fs.Nano3FreshSafetyTrust(
            trust.profile_id,
            trust.revision,
            trust.trust_profile_sha256,
        ),
        fixture=fs.Nano3FreshSafetyFixture(
            trust.fixture_id,
            trust.station_id,
            trust.controller_id,
            trust.controller_firmware_sha256,
            _key_id(fresh_measurement_key),
            _key_id(fresh_acquisition_key),
        ),
        session=fs.Nano3FreshSafetySession(
            session.session_id,
            session.campaign_id,
            session.host_challenge,
            session.operation_nonce,
        ),
        bindings=fs.Nano3FreshSafetyBindings(
            evidence.first_usb_sha256,
            fingerprint.raw_record_sha256,
            safety.contact_readiness_sha256,
            future_by_role["production-qualification"].record_sha256,
            safety.threshold_acquisition_profile_sha256,
            safety.anti_swap_binding_sha256,
            usb.topology_binding_sha256,
        ),
        isolation=fs.Nano3FreshSafetyIsolation(
            True, True, True, True, True, True, True, True, True
        ),
        measurement=fs.Nano3FreshSafetyMeasurement(
            fs.NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_SCHEMA,
            _uuid(86),
            20,
            10,
            fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_RAIL_MV,
            1,
            2,
            fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_CURRENT_MA,
            25_000,
            26_000,
            24_000,
            1_000,
            fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_TEMP_MILLIC,
            NOW + 1,
            NOW + 1,
        ),
        timing=fs.Nano3FreshSafetyTiming(NOW + 1, NOW + 1, NOW + 4),
    )
    fresh_measurement_bytes = fs.canonical_nano3_fixture_fresh_safety_measurement_bytes(
        fresh_expected.measurement
    )
    fresh_record = fs.build_nano3_fixture_fresh_safety_acquisition(
        expected_bindings=fresh_expected,
        measurement_signature=fresh_measurement_key.sign(fresh_measurement_bytes),
        measurement_public_key=_public(fresh_measurement_key),
    )
    fresh_signature = fresh_acquisition_key.sign(fresh_record)
    fresh_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "fresh-safety-acquisition"
    )
    fresh_input = eb.Nano3EraseBoundaryFutureRawInput(
        "fresh-safety-acquisition",
        fresh_record,
        fresh_signature,
        _public(fresh_acquisition_key),
        fresh_expected,
    )
    fresh_reference = eb.Nano3EraseBoundaryFutureReference(
        "fresh-safety-acquisition",
        fs.NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_SCHEMA,
        len(fresh_record),
        _sha(fresh_record),
        len(fresh_signature),
        _sha(fresh_signature),
        len(_public(fresh_acquisition_key)),
        _sha(_public(fresh_acquisition_key)),
    )
    future_inputs = tuple(
        fresh_input if index == fresh_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        fresh_reference if index == fresh_index else item
        for index, item in enumerate(future_references)
    )
    future_by_role = {item.role: item for item in future_references}
    safety = replace(
        safety,
        fresh_safety_acquisition_sha256=fresh_reference.record_sha256,
        fresh_safety_acquired_at_utc=fresh_expected.timing.acquired_at_utc,
    )
    request_key = _key(26)
    global_key = _key(27)
    request_expected = gr.Nano3GlobalConsumptionRequestV2ExpectedBindings(
        request_id=_uuid(88),
        requester_key_id=_key_id(request_key),
        trust=gc.Nano3GlobalConsumptionV2Trust(
            trust.profile_id,
            trust.revision,
            trust.trust_profile_sha256,
        ),
        authority=gr.Nano3GlobalConsumptionRequestV2Authority(
            "dcent.nano3.production-consumption",
            "authority-primary-ca",
            _key_id(global_key),
            _uuid(89),
            100,
            101,
            _sha("global-predecessor-receipt"),
        ),
        session=gc.Nano3GlobalConsumptionV2Session(
            session.session_id,
            session.campaign_id,
            session.host_challenge,
            session.operation_nonce,
        ),
        target=gc.Nano3GlobalConsumptionV2Target(
            identity.operator_asset_id,
            identity.manufacturer,
            fingerprint.projection.model,
            identity.hardware_revision,
            identity.manufacturer_evidence_sha256,
            fingerprint.projection.fingerprint_sha256,
        ),
        bindings=gc.Nano3GlobalConsumptionV2Bindings(
            future_by_role["release-manifest"].record_sha256,
            future_by_role["deployment-permit"].record_sha256,
            future_by_role["production-qualification"].record_sha256,
            future_by_role["protected-coexistence-proof"].record_sha256,
            artifacts[0].sha256,
            artifacts[1].sha256,
            evidence.recovery_set_binding_sha256,
            evidence.first_usb_sha256,
            fingerprint.raw_record_sha256,
            safety.fresh_safety_acquisition_sha256,
        ),
        intent=gr.Nano3GlobalConsumptionRequestV2Intent(
            gr.NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_OPERATION,
            True,
            True,
            True,
            True,
            True,
        ),
        timing=gr.Nano3GlobalConsumptionRequestV2Timing(NOW + 1, NOW + 4),
    )
    request_record = gr.build_nano3_global_consumption_request_v2(
        expected_bindings=request_expected
    )
    request_signature = request_key.sign(request_record)
    request_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "global-consumption-request"
    )
    request_input = eb.Nano3EraseBoundaryFutureRawInput(
        "global-consumption-request",
        request_record,
        request_signature,
        _public(request_key),
        request_expected,
    )
    request_reference = eb.Nano3EraseBoundaryFutureReference(
        "global-consumption-request",
        gr.NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCHEMA,
        len(request_record),
        _sha(request_record),
        len(request_signature),
        _sha(request_signature),
        len(_public(request_key)),
        _sha(_public(request_key)),
    )
    future_inputs = tuple(
        request_input if index == request_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        request_reference if index == request_index else item
        for index, item in enumerate(future_references)
    )
    future_by_role = {item.role: item for item in future_references}
    global_expected = gc.Nano3GlobalConsumptionV2ExpectedBindings(
        receipt_id=_uuid(87),
        request_id=request_expected.request_id,
        request_sha256=request_reference.record_sha256,
        trust=request_expected.trust,
        authority=gc.Nano3GlobalConsumptionV2Authority(
            "dcent.nano3.production-consumption",
            "authority-primary-ca",
            _key_id(global_key),
            _uuid(89),
            100,
            101,
            _sha("global-predecessor-receipt"),
            True,
            True,
            True,
            True,
        ),
        session=request_expected.session,
        target=request_expected.target,
        bindings=request_expected.bindings,
        outcome=gc.NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_OUTCOME,
        timing=gc.Nano3GlobalConsumptionV2Timing(NOW + 1, NOW + 1, NOW + 4),
    )
    global_record = gc.build_nano3_global_consumption_receipt_v2(
        expected_bindings=global_expected
    )
    global_signature = global_key.sign(global_record)
    global_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "global-consumption-receipt"
    )
    global_input = eb.Nano3EraseBoundaryFutureRawInput(
        "global-consumption-receipt",
        global_record,
        global_signature,
        _public(global_key),
        global_expected,
    )
    global_reference = eb.Nano3EraseBoundaryFutureReference(
        "global-consumption-receipt",
        gc.NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCHEMA,
        len(global_record),
        _sha(global_record),
        len(global_signature),
        _sha(global_signature),
        len(_public(global_key)),
        _sha(_public(global_key)),
    )
    future_inputs = tuple(
        global_input if index == global_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        global_reference if index == global_index else item
        for index, item in enumerate(future_references)
    )
    future_by_role = {item.role: item for item in future_references}
    counter = eb.Nano3EraseBoundaryCounter(
        counter_domain=contact_expected.counter.counter_domain,
        predecessor_checkpoint_id=cr.parse_nano3_fixture_contact_checkpoint(
            predecessor.record_bytes
        ).checkpoint_id,
        predecessor_checkpoint_sha256=_sha(predecessor.record_bytes),
        predecessor_counter=first_expected.counter.observation_counter,
        current_checkpoint_id=cr.parse_nano3_fixture_contact_checkpoint(
            current.record_bytes
        ).checkpoint_id,
        current_checkpoint_sha256=_sha(current.record_bytes),
        current_counter=first_expected.counter.observation_counter + 1,
    )
    timing = eb.Nano3EraseBoundaryTiming(
        issued_at_utc=VERIFY_AT,
        observed_at_utc=VERIFY_AT,
        expires_at_utc=VERIFY_AT + 5,
        claimed_permit_expires_at_utc=VERIFY_AT + 300,
    )
    live_usb_key = _key(29)
    live_usb_trust = lc.Nano3LiveUsbCustodyTrust(
        profile_id=trust.profile_id,
        revision=trust.revision,
        profile_sha256=trust.trust_profile_sha256,
    )
    live_usb_fixture = lc.Nano3LiveUsbCustodyFixture(
        fixture_id=trust.fixture_id,
        station_id=trust.station_id,
        controller_id=trust.controller_id,
        controller_firmware_sha256=trust.controller_firmware_sha256,
        fixture_key_id=_key_id(live_usb_key),
    )
    live_usb_session = lc.Nano3LiveUsbCustodySession(
        session_id=session.session_id,
        campaign_id=session.campaign_id,
        host_challenge=session.host_challenge,
        operation_nonce=session.operation_nonce,
    )
    live_usb_topology = lc.Nano3LiveUsbCustodyTopology(
        topology=lc.NANO3_FIXTURE_LIVE_USB_CUSTODY_TOPOLOGY,
        vid=usb.vid,
        pid=usb.pid,
        bus=usb.bus,
        port_numbers=usb.port_numbers,
        physical_path_sha256=usb.topology_binding_sha256,
        loader_sha256=usb.loader_sha256,
        bootrom_observed_before_loader=True,
        loader_uploaded_by_fixture=True,
        host_direct_usb_path_blocked=True,
        fixture_proxy_exclusive=True,
        downstream_reenumeration_continuous=True,
    )
    live_usb_bindings = lc.Nano3LiveUsbCustodyBindings(
        plan_profile=plan.profile,
        write_set_sha256=plan.plan_sha256,
        candidate_image_sha256=artifacts[0].sha256,
        rollback_image_sha256=artifacts[1].sha256,
        recovery_set_binding_sha256=evidence.recovery_set_binding_sha256,
        release_manifest_sha256=future_by_role["release-manifest"].record_sha256,
        deployment_permit_sha256=future_by_role["deployment-permit"].record_sha256,
        global_consumption_receipt_sha256=(
            future_by_role["global-consumption-receipt"].record_sha256
        ),
        first_usb_observation_sha256=evidence.first_usb_sha256,
        live_fingerprint_sha256=fingerprint.raw_record_sha256,
        fresh_safety_acquisition_sha256=safety.fresh_safety_acquisition_sha256,
    )
    live_usb_counter = lc.Nano3LiveUsbCustodyCounter(
        counter_domain=counter.counter_domain,
        predecessor_counter=counter.predecessor_counter,
        custody_counter=counter.current_counter,
        durable_log_committed=True,
    )
    live_usb_timing = lc.Nano3LiveUsbCustodyTiming(
        issued_at_utc=timing.issued_at_utc,
        observed_at_utc=timing.observed_at_utc,
        expires_at_utc=timing.expires_at_utc,
    )
    live_usb_latch = lc.Nano3LiveUsbCustodyLatch(
        state=lc.NANO3_FIXTURE_LIVE_USB_CUSTODY_LATCH_STATE,
        latch_token_sha256=lc.compute_nano3_fixture_live_usb_latch_token_sha256(
            trust=live_usb_trust,
            fixture=live_usb_fixture,
            session=live_usb_session,
            usb=live_usb_topology,
            bindings=live_usb_bindings,
            counter=live_usb_counter,
            timing=live_usb_timing,
        ),
        mutation_latch_armed=True,
        first_erase_observed=False,
    )
    live_usb_expected = lc.Nano3FixtureLiveUsbCustodyExpectedBindings(
        receipt_id=_uuid(84),
        trust=live_usb_trust,
        fixture=live_usb_fixture,
        session=live_usb_session,
        usb=live_usb_topology,
        bindings=live_usb_bindings,
        counter=live_usb_counter,
        latch=live_usb_latch,
        timing=live_usb_timing,
    )
    live_usb_record = lc.build_nano3_fixture_live_usb_custody(
        expected_bindings=live_usb_expected
    )
    live_usb_signature = live_usb_key.sign(live_usb_record)
    live_usb_index = next(
        index
        for index, item in enumerate(future_references)
        if item.role == "live-usb-custody"
    )
    live_usb_input = eb.Nano3EraseBoundaryFutureRawInput(
        role="live-usb-custody",
        record_bytes=live_usb_record,
        signature=live_usb_signature,
        public_key=_public(live_usb_key),
        expected_bindings=live_usb_expected,
    )
    live_usb_reference = eb.Nano3EraseBoundaryFutureReference(
        role="live-usb-custody",
        required_schema=lc.NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA,
        record_size_bytes=len(live_usb_record),
        record_sha256=_sha(live_usb_record),
        signature_size_bytes=len(live_usb_signature),
        signature_sha256=_sha(live_usb_signature),
        public_key_size_bytes=len(_public(live_usb_key)),
        public_key_sha256=_sha(_public(live_usb_key)),
    )
    future_inputs = tuple(
        live_usb_input if index == live_usb_index else item
        for index, item in enumerate(future_inputs)
    )
    future_references = tuple(
        live_usb_reference if index == live_usb_index else item
        for index, item in enumerate(future_references)
    )
    expected = eb.Nano3FixtureEraseBoundaryExpectedBindings(
        boundary_id=_uuid(83),
        trust_profile=trust,
        session=session,
        identity=identity,
        artifacts=artifacts,
        plan=plan,
        usb=usb,
        fingerprint=fingerprint,
        safety=safety,
        evidence=evidence,
        counter=counter,
        timing=timing,
        future_requirements=future_references,
    )
    record = eb.build_nano3_fixture_erase_boundary(expected_bindings=expected)
    return BoundaryBundle(
        expected=expected,
        record=record,
        signature=observer_key.sign(record),
        observer_public_key=_public(observer_key),
        candidate=candidate,
        rollback=rollback,
        loader=loader,
        contact=contact_raw,
        first_usb=first_raw,
        live_fingerprint=live_raw,
        predecessor=predecessor,
        current=current,
        future=future_inputs,
    )


@pytest.fixture(scope="module")
def bundle() -> BoundaryBundle:
    return _make_bundle()


def _verify(
    bundle: BoundaryBundle, **overrides: object
) -> eb.Nano3FixtureEraseBoundaryVerification:
    arguments: Dict[str, object] = {
        "record_bytes": bundle.record,
        "signature": bundle.signature,
        "observer_public_key": bundle.observer_public_key,
        "expected_bindings": bundle.expected,
        "verification_time_utc": VERIFY_AT,
        "candidate_image_bytes": bundle.candidate,
        "rollback_image_bytes": bundle.rollback,
        "loader_bytes": bundle.loader,
        "contact_inputs": bundle.contact,
        "first_usb_inputs": bundle.first_usb,
        "live_fingerprint_bytes": bundle.live_fingerprint,
        "predecessor_checkpoint": bundle.predecessor,
        "current_checkpoint": bundle.current,
        "future_inputs": bundle.future,
    }
    arguments.update(overrides)
    return eb.verify_nano3_fixture_erase_boundary(**arguments)  # type: ignore[arg-type]


def _rebind_release_manifest(
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
    future: Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
]:
    references = expected.future_requirements
    by_role = {item.role: item for item in references}
    artifacts = {item.name: item for item in expected.artifacts}
    qualification = next(
        item for item in future if item.role == "production-qualification"
    ).expected_bindings
    assert type(qualification) is q2.Nano3ProductionQualificationV2ExpectedBindings
    previous = next(
        item for item in future if item.role == "release-manifest"
    ).expected_bindings
    assert type(previous) is r6.K230ReleaseManifestV6ExpectedBindings
    key = _key(20)
    measurement_sha256 = _sha(
        q2.canonical_nano3_production_qualification_v2_measurement_bytes(
            qualification.measurement
        )
    )
    release_expected = r6.K230ReleaseManifestV6ExpectedBindings(
        previous.release_id,
        previous.generation,
        previous.phase,
        r6.K230ReleaseV6Trust(
            expected.trust_profile.trust_profile_sha256,
            _key_id(key),
        ),
        r6.K230ReleaseV6Target(
            expected.identity.manufacturer,
            expected.fingerprint.projection.model,
            expected.identity.target_profile,
            expected.identity.hardware_revision,
            expected.identity.operator_asset_id,
            expected.identity.manufacturer_evidence_sha256,
            expected.fingerprint.projection.fingerprint_sha256,
        ),
        r6.K230ReleaseV6Artifacts(
            artifacts["candidate-image"].size_bytes,
            artifacts["candidate-image"].sha256,
            artifacts["rollback-image"].size_bytes,
            artifacts["rollback-image"].sha256,
            artifacts["loader"].size_bytes,
            artifacts["loader"].sha256,
            expected.evidence.recovery_set_binding_sha256,
        ),
        r6.K230ReleaseV6PhysicalEvidence(
            by_role["production-qualification"].record_sha256,
            by_role["protected-coexistence-proof"].record_sha256,
            measurement_sha256,
            qualification.measurement.measurement_record_sha256,
            qualification.measurement.acquisition_envelope_sha256,
            qualification.measurement.cutoff_trace_set_sha256,
            qualification.measurement.fault_matrix_sha256,
            qualification.measurement.calibration_manifest_sha256,
            qualification.measurement.charger_qualification_sha256,
            qualification.measurement.cable_qualification_sha256,
            qualification.measurement.thermal_soak_sha256,
            qualification.measurement.factory_restore_sha256,
            qualification.measurement.evidence_manifest_sha256,
        ),
        r6.K230ReleaseV6Execution(
            expected.plan.profile,
            expected.plan.plan_sha256,
            r6.K230_RELEASE_MANIFEST_V6_WRITE_ORDER,
            r6.K230_RELEASE_MANIFEST_V6_DATA_POLICY,
        ),
        replace(
            previous.promotion,
            promotion_receipt_sha256=(
                by_role["fixture-run-receipt"].record_sha256
            ),
        ),
        previous.approval,
    )
    record = r6.build_k230_release_manifest_v6(expected_bindings=release_expected)
    signature = key.sign(record)
    public_key = _public(key)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "release-manifest",
        record,
        signature,
        public_key,
        release_expected,
    )
    replacement_reference = eb.Nano3EraseBoundaryFutureReference(
        "release-manifest",
        r6.K230_RELEASE_MANIFEST_V6_SCHEMA,
        len(record),
        _sha(record),
        len(signature),
        _sha(signature),
        len(public_key),
        _sha(public_key),
    )
    updated_future = tuple(
        replacement_input if item.role == "release-manifest" else item
        for item in future
    )
    updated_references = tuple(
        replacement_reference if item.role == "release-manifest" else item
        for item in references
    )
    return replace(expected, future_requirements=updated_references), updated_future


def _rebind_permit(
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
    future: Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
]:
    references = expected.future_requirements
    by_role = {item.role: item for item in references}
    artifacts = {item.name: item for item in expected.artifacts}
    qualification = next(
        item for item in future if item.role == "production-qualification"
    ).expected_bindings
    assert type(qualification) is q2.Nano3ProductionQualificationV2ExpectedBindings
    previous = next(
        item for item in future if item.role == "deployment-permit"
    ).expected_bindings
    assert type(previous) is p3.Nano3DeploymentPermitV3ExpectedBindings
    key = _key(21)
    permit_expected = p3.Nano3DeploymentPermitV3ExpectedBindings(
        previous.permit_id,
        p3.Nano3PermitV3Trust(
            expected.trust_profile.trust_profile_sha256,
            _key_id(key),
        ),
        p3.Nano3PermitV3Release(
            by_role["release-manifest"].record_sha256,
            artifacts["candidate-image"].sha256,
            artifacts["rollback-image"].sha256,
            artifacts["loader"].sha256,
            by_role["production-qualification"].record_sha256,
            by_role["protected-coexistence-proof"].record_sha256,
        ),
        p3.Nano3PermitV3Target(
            expected.identity.manufacturer,
            expected.fingerprint.projection.model,
            expected.identity.target_profile,
            expected.identity.hardware_revision,
            expected.identity.operator_asset_id,
            expected.identity.manufacturer_evidence_sha256,
            expected.fingerprint.projection.fingerprint_sha256,
        ),
        p3.Nano3PermitV3Fixture(
            expected.trust_profile.fixture_id,
            expected.trust_profile.station_id,
            expected.trust_profile.controller_id,
            expected.trust_profile.controller_firmware_sha256,
            qualification.power_chain.charger_asset_id,
            qualification.power_chain.charger_identity_sha256,
            qualification.power_chain.cable_asset_id,
            qualification.power_chain.cable_identity_sha256,
        ),
        p3.Nano3PermitV3Session(
            expected.session.session_id,
            expected.session.campaign_id,
            expected.session.host_challenge,
            expected.session.operation_nonce,
        ),
        p3.Nano3PermitV3RecoveryCounter(
            expected.evidence.recovery_set_binding_sha256,
            expected.counter.counter_domain,
            expected.counter.predecessor_counter,
            expected.counter.current_counter,
        ),
        previous.preflight,
        p3.Nano3PermitV3Validity(
            previous.validity.issued_at_utc,
            expected.timing.claimed_permit_expires_at_utc,
        ),
        previous.approval,
    )
    record = p3.build_nano3_deployment_permit_v3(
        expected_bindings=permit_expected
    )
    signature = key.sign(record)
    public_key = _public(key)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "deployment-permit",
        record,
        signature,
        public_key,
        permit_expected,
    )
    replacement_reference = eb.Nano3EraseBoundaryFutureReference(
        "deployment-permit",
        p3.NANO3_DEPLOYMENT_PERMIT_V3_SCHEMA,
        len(record),
        _sha(record),
        len(signature),
        _sha(signature),
        len(public_key),
        _sha(public_key),
    )
    updated_future = tuple(
        replacement_input if item.role == "deployment-permit" else item
        for item in future
    )
    updated_references = tuple(
        replacement_reference if item.role == "deployment-permit" else item
        for item in references
    )
    return replace(expected, future_requirements=updated_references), updated_future


def _cascade_release_change(
    bundle: BoundaryBundle,
    release_expected: r6.K230ReleaseManifestV6ExpectedBindings,
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
    eb.Nano3EraseBoundaryContactRawInputs,
    eb.Nano3EraseBoundaryFirstUsbRawInputs,
]:
    key = _key(20)
    release_record = r6.build_k230_release_manifest_v6(
        expected_bindings=release_expected
    )
    release_signature = key.sign(release_record)
    release_input = eb.Nano3EraseBoundaryFutureRawInput(
        "release-manifest",
        release_record,
        release_signature,
        _public(key),
        release_expected,
    )
    release_reference = eb.Nano3EraseBoundaryFutureReference(
        "release-manifest",
        r6.K230_RELEASE_MANIFEST_V6_SCHEMA,
        len(release_record),
        _sha(release_record),
        len(release_signature),
        _sha(release_signature),
        len(_public(key)),
        _sha(_public(key)),
    )
    future = tuple(
        release_input if item.role == "release-manifest" else item
        for item in bundle.future
    )
    references = tuple(
        release_reference if item.role == "release-manifest" else item
        for item in bundle.expected.future_requirements
    )
    contact_expected = replace(
        bundle.contact.expected_bindings,
        release=replace(
            bundle.contact.expected_bindings.release,
            release_manifest_sha256=release_reference.record_sha256,
        ),
    )
    contact_record = cr.build_nano3_fixture_contact_readiness(
        expected_bindings=contact_expected
    )
    contact = replace(
        bundle.contact,
        record_bytes=contact_record,
        signature=READINESS_KEY.sign(contact_record),
        expected_bindings=contact_expected,
    )
    first_expected = replace(
        bundle.first_usb.expected_bindings,
        bindings=replace(
            bundle.first_usb.expected_bindings.bindings,
            manifest_sha256=release_reference.record_sha256,
            contact_readiness_sha256=_sha(contact_record),
        ),
    )
    first_record = fu.canonical_nano3_fixture_first_usb_observation_bytes(
        fu._observation_projection(first_expected)
    )
    first = replace(
        bundle.first_usb,
        record_bytes=first_record,
        signature=_key(6).sign(first_record),
        expected_bindings=first_expected,
    )
    evidence = replace(
        bundle.expected.evidence,
        first_usb_sha256=_sha(first_record),
    )
    safety = replace(
        bundle.expected.safety,
        contact_readiness_sha256=_sha(contact_record),
    )
    usb = replace(bundle.expected.usb, topology_binding_sha256="0" * 64)
    usb = replace(
        usb,
        topology_binding_sha256=eb.compute_nano3_fixture_erase_boundary_topology_sha256(
            usb,
            bundle.expected.session,
            evidence.first_usb_sha256,
            bundle.expected.fingerprint,
        ),
    )
    expected = replace(
        bundle.expected,
        evidence=evidence,
        safety=safety,
        usb=usb,
        future_requirements=references,
    )
    expected, future = _rebind_fresh_safety(expected, future)
    expected, future = _rebind_global_consumption(expected, future)
    expected, future = _rebind_live_usb(expected, future)
    return expected, future, contact, first


def _cascade_permit_change(
    bundle: BoundaryBundle,
    permit_expected: p3.Nano3DeploymentPermitV3ExpectedBindings,
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
    eb.Nano3EraseBoundaryContactRawInputs,
    eb.Nano3EraseBoundaryFirstUsbRawInputs,
]:
    key = _key(21)
    permit_record = p3.build_nano3_deployment_permit_v3(
        expected_bindings=permit_expected
    )
    permit_signature = key.sign(permit_record)
    permit_input = eb.Nano3EraseBoundaryFutureRawInput(
        "deployment-permit",
        permit_record,
        permit_signature,
        _public(key),
        permit_expected,
    )
    permit_reference = eb.Nano3EraseBoundaryFutureReference(
        "deployment-permit",
        p3.NANO3_DEPLOYMENT_PERMIT_V3_SCHEMA,
        len(permit_record),
        _sha(permit_record),
        len(permit_signature),
        _sha(permit_signature),
        len(_public(key)),
        _sha(_public(key)),
    )
    future = tuple(
        permit_input if item.role == "deployment-permit" else item
        for item in bundle.future
    )
    references = tuple(
        permit_reference if item.role == "deployment-permit" else item
        for item in bundle.expected.future_requirements
    )
    contact_expected = replace(
        bundle.contact.expected_bindings,
        release=replace(
            bundle.contact.expected_bindings.release,
            permit_sha256=permit_reference.record_sha256,
        ),
    )
    contact_record = cr.build_nano3_fixture_contact_readiness(
        expected_bindings=contact_expected
    )
    contact = replace(
        bundle.contact,
        record_bytes=contact_record,
        signature=READINESS_KEY.sign(contact_record),
        expected_bindings=contact_expected,
    )
    first_expected = replace(
        bundle.first_usb.expected_bindings,
        bindings=replace(
            bundle.first_usb.expected_bindings.bindings,
            permit_sha256=permit_reference.record_sha256,
            contact_readiness_sha256=_sha(contact_record),
        ),
    )
    first_record = fu.canonical_nano3_fixture_first_usb_observation_bytes(
        fu._observation_projection(first_expected)
    )
    first = replace(
        bundle.first_usb,
        record_bytes=first_record,
        signature=_key(6).sign(first_record),
        expected_bindings=first_expected,
    )
    evidence = replace(bundle.expected.evidence, first_usb_sha256=_sha(first_record))
    safety = replace(
        bundle.expected.safety,
        contact_readiness_sha256=_sha(contact_record),
    )
    usb = replace(bundle.expected.usb, topology_binding_sha256="0" * 64)
    usb = replace(
        usb,
        topology_binding_sha256=eb.compute_nano3_fixture_erase_boundary_topology_sha256(
            usb,
            bundle.expected.session,
            evidence.first_usb_sha256,
            bundle.expected.fingerprint,
        ),
    )
    expected = replace(
        bundle.expected,
        evidence=evidence,
        safety=safety,
        usb=usb,
        future_requirements=references,
    )
    expected, future = _rebind_fresh_safety(expected, future)
    expected, future = _rebind_global_consumption(expected, future)
    expected, future = _rebind_live_usb(expected, future)
    return expected, future, contact, first


def _rebind_protected_evidence(
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
    future: Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
    protected_expected: pc3.Nano3ProtectedCoexistenceProofV3ExpectedBindings,
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
    pc3.Nano3ProtectedCoexistenceProofV3ExpectedBindings,
]:
    previous = next(
        item for item in future if item.role == "protected-coexistence-evidence"
    ).expected_bindings
    assert type(previous) is pe2.Nano3ProtectedEvidenceV2ExpectedBindings
    evidence_key = _key(23)
    run = protected_expected.run_summary
    boot_observed_at = min(
        previous.boot_identity.observed_at_utc,
        run.observation_started_at_utc,
    )
    stock_observed_at = min(
        max(previous.stock_btcminer_runtime.observed_at_utc, boot_observed_at),
        run.observation_started_at_utc,
    )
    payout_observed_at = min(
        max(
            previous.payout_address_validation.observed_at_utc,
            run.observation_started_at_utc,
        ),
        run.observation_ended_at_utc,
    )
    post_hash_observed_at = max(
        previous.post_hash_ssh_management.observed_at_utc,
        run.observation_ended_at_utc,
    )
    items: Tuple[pe2.Nano3ProtectedEvidenceV2Item, ...] = (
        replace(
            previous.boot_identity,
            boot_id=run.boot_id,
            observed_at_utc=boot_observed_at,
            kernel_release=run.kernel_release,
            rootfs_slot=run.rootfs_slot,
        ),
        replace(
            previous.mining_share_window,
            observation_started_at_utc=run.observation_started_at_utc,
            observation_ended_at_utc=run.observation_ended_at_utc,
            accepted_share_delta=run.accepted_share_delta,
            rejected_shares=run.rejected_shares,
            hardware_errors=run.hardware_errors,
            hashrate_hs=run.hashrate_hs,
        ),
        replace(
            previous.payout_address_validation,
            observed_at_utc=payout_observed_at,
        ),
        replace(
            previous.post_hash_ssh_management,
            observed_at_utc=post_hash_observed_at,
            ssh_responsive_after_hashing=run.ssh_responsive_after_hashing,
        ),
        replace(
            previous.stock_btcminer_runtime,
            observed_at_utc=stock_observed_at,
            btcminer_executable_sha256=run.btcminer_executable_sha256,
            btcminer_process_owner=run.btcminer_process_owner,
            stock_btcminer_owner_confirmed=run.stock_btcminer_owner_confirmed,
            dcentrald_autostart_disabled=run.dcentrald_autostart_disabled,
        ),
        replace(
            previous.thermal_fan_snapshot,
            observed_at_utc=post_hash_observed_at,
            fan_rpm=run.fan_rpm,
            inlet_temperature_millic=run.inlet_temperature_millic,
            outlet_temperature_millic=run.outlet_temperature_millic,
        ),
    )
    manifest = pe2.build_nano3_protected_evidence_v2_manifest(
        bundle_id=previous.bundle_id,
        items=items,
    )
    digests = {item.evidence_type: item.sha256 for item in manifest.items}
    run = replace(
        run,
        evidence_manifest_sha256=_sha(
            pe2.canonical_nano3_protected_evidence_v2_manifest_bytes(manifest)
        ),
        boot_identity_sha256=digests["boot-identity"],
        mining_share_window_sha256=digests["mining-share-window"],
        payout_address_validation_sha256=digests["payout-address-validation"],
        post_hash_ssh_management_sha256=digests["post-hash-ssh-management"],
        stock_btcminer_runtime_sha256=digests["stock-btcminer-runtime"],
        thermal_fan_snapshot_sha256=digests["thermal-fan-snapshot"],
    )
    protected_expected = replace(protected_expected, run_summary=run)
    evidence_expected = pe2.Nano3ProtectedEvidenceV2ExpectedBindings(
        previous.bundle_id,
        pe2.Nano3ProtectedEvidenceV2Trust(
            expected.trust_profile.trust_profile_sha256,
            _key_id(evidence_key),
        ),
        rr.Nano3FixtureRunReceiptV2Release(
            protected_expected.promotion.candidate_manifest_sha256,
            protected_expected.promotion.deployment_permit_sha256,
            protected_expected.promotion.production_qualification_sha256,
            protected_expected.promotion.candidate_image_sha256,
        ),
        protected_expected.target,
        protected_expected.fixture,
        rr.Nano3FixtureRunReceiptV2Session(
            expected.session.session_id,
            expected.session.campaign_id,
            expected.session.host_challenge,
            expected.session.operation_nonce,
        ),
        run,
        *items,
        manifest,
    )
    record = pe2.build_nano3_protected_evidence_v2(
        expected_bindings=evidence_expected
    )
    signature = evidence_key.sign(record)
    public_key = _public(evidence_key)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "protected-coexistence-evidence",
        record,
        signature,
        public_key,
        evidence_expected,
    )
    replacement_reference = eb.Nano3EraseBoundaryFutureReference(
        "protected-coexistence-evidence",
        pe2.NANO3_PROTECTED_EVIDENCE_V2_SCHEMA,
        len(record),
        _sha(record),
        len(signature),
        _sha(signature),
        len(public_key),
        _sha(public_key),
    )
    updated_future = tuple(
        replacement_input
        if item.role == "protected-coexistence-evidence"
        else item
        for item in future
    )
    updated_references = tuple(
        replacement_reference
        if item.role == "protected-coexistence-evidence"
        else item
        for item in expected.future_requirements
    )
    return (
        replace(expected, future_requirements=updated_references),
        updated_future,
        protected_expected,
    )


def _rebind_fixture_run_receipt(
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
    future: Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
    protected_expected: pc3.Nano3ProtectedCoexistenceProofV3ExpectedBindings,
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
    pc3.Nano3ProtectedCoexistenceProofV3ExpectedBindings,
]:
    previous = next(
        item for item in future if item.role == "fixture-run-receipt"
    ).expected_bindings
    assert type(previous) is rr.Nano3FixtureRunReceiptV2ExpectedBindings
    run_key = _key(24)
    run = protected_expected.run_summary
    receipt_expected = rr.Nano3FixtureRunReceiptV2ExpectedBindings(
        previous.receipt_id,
        rr.Nano3FixtureRunReceiptV2Trust(
            expected.trust_profile.trust_profile_sha256,
            _key_id(run_key),
        ),
        rr.Nano3FixtureRunReceiptV2Release(
            protected_expected.promotion.candidate_manifest_sha256,
            protected_expected.promotion.deployment_permit_sha256,
            protected_expected.promotion.production_qualification_sha256,
            protected_expected.promotion.candidate_image_sha256,
        ),
        protected_expected.target,
        protected_expected.fixture,
        rr.Nano3FixtureRunReceiptV2Session(
            expected.session.session_id,
            expected.session.campaign_id,
            expected.session.host_challenge,
            expected.session.operation_nonce,
        ),
        run,
        rr.Nano3FixtureRunReceiptV2Commit(
            run.counter_domain,
            run.predecessor_counter,
            run.receipt_counter,
            run.observation_ended_at_utc + 1,
            True,
            True,
            rr.NANO3_FIXTURE_RUN_RECEIPT_V2_OUTCOME,
        ),
    )
    record = rr.build_nano3_fixture_run_receipt_v2(
        expected_bindings=receipt_expected
    )
    signature = run_key.sign(record)
    public_key = _public(run_key)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "fixture-run-receipt",
        record,
        signature,
        public_key,
        receipt_expected,
    )
    replacement_reference = eb.Nano3EraseBoundaryFutureReference(
        "fixture-run-receipt",
        rr.NANO3_FIXTURE_RUN_RECEIPT_V2_SCHEMA,
        len(record),
        _sha(record),
        len(signature),
        _sha(signature),
        len(public_key),
        _sha(public_key),
    )
    updated_future = tuple(
        replacement_input if item.role == "fixture-run-receipt" else item
        for item in future
    )
    updated_references = tuple(
        replacement_reference if item.role == "fixture-run-receipt" else item
        for item in expected.future_requirements
    )
    updated_expected = replace(expected, future_requirements=updated_references)
    updated_protected = replace(
        protected_expected,
        promotion=replace(
            protected_expected.promotion,
            post_run_receipt_sha256=replacement_reference.record_sha256,
        ),
    )
    return updated_expected, updated_future, updated_protected


def _cascade_protected_proof_change(
    bundle: BoundaryBundle,
    protected_expected: pc3.Nano3ProtectedCoexistenceProofV3ExpectedBindings,
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
    eb.Nano3EraseBoundaryContactRawInputs,
    eb.Nano3EraseBoundaryFirstUsbRawInputs,
]:
    expected, future, protected_expected = _rebind_protected_evidence(
        bundle.expected,
        bundle.future,
        protected_expected,
    )
    expected, future, protected_expected = _rebind_fixture_run_receipt(
        expected,
        future,
        protected_expected,
    )
    safety_key = _key(25)
    run_key = _key(24)
    run_bytes = pc3.canonical_nano3_protected_coexistence_run_summary_v2_bytes(
        protected_expected.run_summary
    )
    protected_record = pc3.build_nano3_protected_coexistence_proof_v3(
        expected_bindings=protected_expected,
        run_signature=run_key.sign(run_bytes),
        run_public_key=_public(run_key),
    )
    protected_signature = safety_key.sign(protected_record)
    protected_input = eb.Nano3EraseBoundaryFutureRawInput(
        "protected-coexistence-proof",
        protected_record,
        protected_signature,
        _public(safety_key),
        protected_expected,
    )
    protected_reference = eb.Nano3EraseBoundaryFutureReference(
        "protected-coexistence-proof",
        pc3.NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCHEMA,
        len(protected_record),
        _sha(protected_record),
        len(protected_signature),
        _sha(protected_signature),
        len(_public(safety_key)),
        _sha(_public(safety_key)),
    )
    future = tuple(
        protected_input if item.role == "protected-coexistence-proof" else item
        for item in future
    )
    references = tuple(
        protected_reference
        if item.role == "protected-coexistence-proof"
        else item
        for item in expected.future_requirements
    )
    expected = replace(expected, future_requirements=references)
    expected, future = _rebind_release_manifest(expected, future)
    expected, future = _rebind_permit(expected, future)
    by_role = {item.role: item for item in expected.future_requirements}
    contact_expected = replace(
        bundle.contact.expected_bindings,
        release=replace(
            bundle.contact.expected_bindings.release,
            release_manifest_sha256=by_role["release-manifest"].record_sha256,
            permit_sha256=by_role["deployment-permit"].record_sha256,
            protected_evidence_sha256=(
                by_role["protected-coexistence-evidence"].record_sha256
            ),
            fixture_run_receipt_sha256=by_role["fixture-run-receipt"].record_sha256,
            protected_proof_sha256=protected_reference.record_sha256,
        ),
    )
    contact_record = cr.build_nano3_fixture_contact_readiness(
        expected_bindings=contact_expected
    )
    contact = replace(
        bundle.contact,
        record_bytes=contact_record,
        signature=READINESS_KEY.sign(contact_record),
        expected_bindings=contact_expected,
    )
    first_expected = replace(
        bundle.first_usb.expected_bindings,
        bindings=replace(
            bundle.first_usb.expected_bindings.bindings,
            manifest_sha256=by_role["release-manifest"].record_sha256,
            permit_sha256=by_role["deployment-permit"].record_sha256,
            contact_readiness_sha256=_sha(contact_record),
        ),
    )
    first_record = fu.canonical_nano3_fixture_first_usb_observation_bytes(
        fu._observation_projection(first_expected)
    )
    first = replace(
        bundle.first_usb,
        record_bytes=first_record,
        signature=_key(6).sign(first_record),
        expected_bindings=first_expected,
    )
    evidence = replace(expected.evidence, first_usb_sha256=_sha(first_record))
    safety = replace(expected.safety, contact_readiness_sha256=_sha(contact_record))
    usb = replace(expected.usb, topology_binding_sha256="0" * 64)
    usb = replace(
        usb,
        topology_binding_sha256=eb.compute_nano3_fixture_erase_boundary_topology_sha256(
            usb,
            expected.session,
            evidence.first_usb_sha256,
            expected.fingerprint,
        ),
    )
    expected = replace(expected, evidence=evidence, safety=safety, usb=usb)
    expected, future = _rebind_fresh_safety(expected, future)
    expected, future = _rebind_global_consumption(expected, future)
    expected, future = _rebind_live_usb(expected, future)
    return expected, future, contact, first


def _cascade_qualification_change(
    bundle: BoundaryBundle,
    base_expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
    qualification_expected: q2.Nano3ProductionQualificationV2ExpectedBindings,
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
    eb.Nano3EraseBoundaryContactRawInputs,
    eb.Nano3EraseBoundaryFirstUsbRawInputs,
]:
    measurement_key = _key(36)
    safety_key = _key(22)
    measurement_bytes = (
        q2.canonical_nano3_production_qualification_v2_measurement_bytes(
            qualification_expected.measurement
        )
    )
    qualification_record = q2.build_nano3_production_qualification_v2(
        expected_bindings=qualification_expected,
        measurement_signature=measurement_key.sign(measurement_bytes),
        measurement_public_key=_public(measurement_key),
    )
    qualification_signature = safety_key.sign(qualification_record)
    qualification_input = eb.Nano3EraseBoundaryFutureRawInput(
        "production-qualification",
        qualification_record,
        qualification_signature,
        _public(safety_key),
        qualification_expected,
    )
    qualification_reference = eb.Nano3EraseBoundaryFutureReference(
        "production-qualification",
        q2.NANO3_PRODUCTION_QUALIFICATION_V2_SCHEMA,
        len(qualification_record),
        _sha(qualification_record),
        len(qualification_signature),
        _sha(qualification_signature),
        len(_public(safety_key)),
        _sha(_public(safety_key)),
    )
    future = tuple(
        qualification_input if item.role == "production-qualification" else item
        for item in bundle.future
    )
    references = tuple(
        qualification_reference if item.role == "production-qualification" else item
        for item in base_expected.future_requirements
    )
    base_expected = replace(base_expected, future_requirements=references)
    base_expected, future = _rebind_release_manifest(base_expected, future)
    release_reference = next(
        item
        for item in base_expected.future_requirements
        if item.role == "release-manifest"
    )

    contact_expected = replace(
        bundle.contact.expected_bindings,
        release=replace(
            bundle.contact.expected_bindings.release,
            release_manifest_sha256=release_reference.record_sha256,
            qualification_record_sha256=qualification_reference.record_sha256,
        ),
    )
    contact_record = cr.build_nano3_fixture_contact_readiness(
        expected_bindings=contact_expected
    )
    contact = replace(
        bundle.contact,
        record_bytes=contact_record,
        signature=READINESS_KEY.sign(contact_record),
        expected_bindings=contact_expected,
    )
    first_expected = replace(
        bundle.first_usb.expected_bindings,
        bindings=replace(
            bundle.first_usb.expected_bindings.bindings,
            manifest_sha256=release_reference.record_sha256,
            contact_readiness_sha256=_sha(contact_record),
        ),
    )
    first_record = fu.canonical_nano3_fixture_first_usb_observation_bytes(
        fu._observation_projection(first_expected)
    )
    first = replace(
        bundle.first_usb,
        record_bytes=first_record,
        signature=_key(6).sign(first_record),
        expected_bindings=first_expected,
    )
    evidence = replace(
        base_expected.evidence,
        first_usb_sha256=_sha(first_record),
    )
    safety = replace(
        base_expected.safety,
        contact_readiness_sha256=_sha(contact_record),
    )
    usb = replace(base_expected.usb, topology_binding_sha256="0" * 64)
    usb = replace(
        usb,
        topology_binding_sha256=eb.compute_nano3_fixture_erase_boundary_topology_sha256(
            usb,
            base_expected.session,
            evidence.first_usb_sha256,
            base_expected.fingerprint,
        ),
    )
    expected = replace(
        base_expected,
        evidence=evidence,
        safety=safety,
        usb=usb,
        future_requirements=base_expected.future_requirements,
    )
    expected, future = _rebind_fresh_safety(expected, future)
    expected, future = _rebind_global_consumption(expected, future)
    expected, future = _rebind_live_usb(expected, future)
    return expected, future, contact, first


def _rebind_live_usb(
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
    future: Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
]:
    references = expected.future_requirements
    by_role = {item.role: item for item in references}
    artifacts = {item.name: item for item in expected.artifacts}
    key = _key(29)
    trust = lc.Nano3LiveUsbCustodyTrust(
        expected.trust_profile.profile_id,
        expected.trust_profile.revision,
        expected.trust_profile.trust_profile_sha256,
    )
    fixture = lc.Nano3LiveUsbCustodyFixture(
        expected.trust_profile.fixture_id,
        expected.trust_profile.station_id,
        expected.trust_profile.controller_id,
        expected.trust_profile.controller_firmware_sha256,
        _key_id(key),
    )
    session = lc.Nano3LiveUsbCustodySession(
        expected.session.session_id,
        expected.session.campaign_id,
        expected.session.host_challenge,
        expected.session.operation_nonce,
    )
    topology = lc.Nano3LiveUsbCustodyTopology(
        lc.NANO3_FIXTURE_LIVE_USB_CUSTODY_TOPOLOGY,
        expected.usb.vid,
        expected.usb.pid,
        expected.usb.bus,
        expected.usb.port_numbers,
        expected.usb.topology_binding_sha256,
        expected.usb.loader_sha256,
        True,
        True,
        True,
        True,
        True,
    )
    bindings = lc.Nano3LiveUsbCustodyBindings(
        expected.plan.profile,
        expected.plan.plan_sha256,
        artifacts["candidate-image"].sha256,
        artifacts["rollback-image"].sha256,
        expected.evidence.recovery_set_binding_sha256,
        by_role["release-manifest"].record_sha256,
        by_role["deployment-permit"].record_sha256,
        by_role["global-consumption-receipt"].record_sha256,
        expected.evidence.first_usb_sha256,
        expected.fingerprint.raw_record_sha256,
        expected.safety.fresh_safety_acquisition_sha256,
    )
    counter = lc.Nano3LiveUsbCustodyCounter(
        expected.counter.counter_domain,
        expected.counter.predecessor_counter,
        expected.counter.current_counter,
        True,
    )
    timing = lc.Nano3LiveUsbCustodyTiming(
        expected.timing.issued_at_utc,
        expected.timing.observed_at_utc,
        expected.timing.expires_at_utc,
    )
    latch = lc.Nano3LiveUsbCustodyLatch(
        lc.NANO3_FIXTURE_LIVE_USB_CUSTODY_LATCH_STATE,
        lc.compute_nano3_fixture_live_usb_latch_token_sha256(
            trust=trust,
            fixture=fixture,
            session=session,
            usb=topology,
            bindings=bindings,
            counter=counter,
            timing=timing,
        ),
        True,
        False,
    )
    live_expected = lc.Nano3FixtureLiveUsbCustodyExpectedBindings(
        _uuid(84), trust, fixture, session, topology, bindings, counter, latch, timing
    )
    record = lc.build_nano3_fixture_live_usb_custody(expected_bindings=live_expected)
    signature = key.sign(record)
    public_key = _public(key)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "live-usb-custody", record, signature, public_key, live_expected
    )
    replacement_reference = eb.Nano3EraseBoundaryFutureReference(
        "live-usb-custody",
        lc.NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA,
        len(record),
        _sha(record),
        len(signature),
        _sha(signature),
        len(public_key),
        _sha(public_key),
    )
    updated_future = tuple(
        replacement_input if item.role == "live-usb-custody" else item for item in future
    )
    updated_references = tuple(
        replacement_reference if item.role == "live-usb-custody" else item
        for item in references
    )
    return replace(expected, future_requirements=updated_references), updated_future


def _rebind_fresh_safety(
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
    future: Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
]:
    references = expected.future_requirements
    by_role = {item.role: item for item in references}
    measurement_key = _key(35)
    acquisition_key = _key(28)
    acquired_at = expected.safety.fresh_safety_acquired_at_utc
    fresh_expected = fs.Nano3FixtureFreshSafetyExpectedBindings(
        _uuid(85),
        fs.Nano3FreshSafetyTrust(
            expected.trust_profile.profile_id,
            expected.trust_profile.revision,
            expected.trust_profile.trust_profile_sha256,
        ),
        fs.Nano3FreshSafetyFixture(
            expected.trust_profile.fixture_id,
            expected.trust_profile.station_id,
            expected.trust_profile.controller_id,
            expected.trust_profile.controller_firmware_sha256,
            _key_id(measurement_key),
            _key_id(acquisition_key),
        ),
        fs.Nano3FreshSafetySession(
            expected.session.session_id,
            expected.session.campaign_id,
            expected.session.host_challenge,
            expected.session.operation_nonce,
        ),
        fs.Nano3FreshSafetyBindings(
            expected.evidence.first_usb_sha256,
            expected.fingerprint.raw_record_sha256,
            expected.safety.contact_readiness_sha256,
            by_role["production-qualification"].record_sha256,
            expected.safety.threshold_acquisition_profile_sha256,
            expected.safety.anti_swap_binding_sha256,
            expected.usb.topology_binding_sha256,
        ),
        fs.Nano3FreshSafetyIsolation(
            True, True, True, True, True, True, True, True, True
        ),
        fs.Nano3FreshSafetyMeasurement(
            fs.NANO3_FIXTURE_FRESH_SAFETY_MEASUREMENT_SCHEMA,
            _uuid(86),
            20,
            10,
            fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_RAIL_MV,
            1,
            2,
            fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_CURRENT_MA,
            25_000,
            26_000,
            24_000,
            1_000,
            fs.NANO3_FIXTURE_FRESH_SAFETY_MAX_TEMP_MILLIC,
            acquired_at,
            acquired_at,
        ),
        fs.Nano3FreshSafetyTiming(acquired_at, acquired_at, acquired_at + 3),
    )
    measurement_bytes = fs.canonical_nano3_fixture_fresh_safety_measurement_bytes(
        fresh_expected.measurement
    )
    record = fs.build_nano3_fixture_fresh_safety_acquisition(
        expected_bindings=fresh_expected,
        measurement_signature=measurement_key.sign(measurement_bytes),
        measurement_public_key=_public(measurement_key),
    )
    signature = acquisition_key.sign(record)
    public_key = _public(acquisition_key)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "fresh-safety-acquisition",
        record,
        signature,
        public_key,
        fresh_expected,
    )
    replacement_reference = eb.Nano3EraseBoundaryFutureReference(
        "fresh-safety-acquisition",
        fs.NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_SCHEMA,
        len(record),
        _sha(record),
        len(signature),
        _sha(signature),
        len(public_key),
        _sha(public_key),
    )
    updated_future = tuple(
        replacement_input if item.role == "fresh-safety-acquisition" else item
        for item in future
    )
    updated_references = tuple(
        replacement_reference if item.role == "fresh-safety-acquisition" else item
        for item in references
    )
    updated_safety = replace(
        expected.safety,
        fresh_safety_acquisition_sha256=replacement_reference.record_sha256,
    )
    return (
        replace(
            expected,
            safety=updated_safety,
            future_requirements=updated_references,
        ),
        updated_future,
    )


def _rebind_global_consumption(
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
    future: Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
]:
    expected, future = _rebind_global_consumption_request(expected, future)
    references = expected.future_requirements
    by_role = {item.role: item for item in references}
    request_input = next(
        item for item in future if item.role == "global-consumption-request"
    )
    request_expected = request_input.expected_bindings
    assert type(request_expected) is gr.Nano3GlobalConsumptionRequestV2ExpectedBindings
    key = _key(27)
    observed_at = expected.safety.fresh_safety_acquired_at_utc
    global_expected = gc.Nano3GlobalConsumptionV2ExpectedBindings(
        _uuid(87),
        request_expected.request_id,
        by_role["global-consumption-request"].record_sha256,
        request_expected.trust,
        gc.Nano3GlobalConsumptionV2Authority(
            "dcent.nano3.production-consumption",
            "authority-primary-ca",
            _key_id(key),
            _uuid(89),
            100,
            101,
            _sha("global-predecessor-receipt"),
            True,
            True,
            True,
            True,
        ),
        request_expected.session,
        request_expected.target,
        request_expected.bindings,
        gc.NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_OUTCOME,
        gc.Nano3GlobalConsumptionV2Timing(
            observed_at,
            observed_at,
            observed_at + 3,
        ),
    )
    record = gc.build_nano3_global_consumption_receipt_v2(
        expected_bindings=global_expected
    )
    signature = key.sign(record)
    public_key = _public(key)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "global-consumption-receipt",
        record,
        signature,
        public_key,
        global_expected,
    )
    replacement_reference = eb.Nano3EraseBoundaryFutureReference(
        "global-consumption-receipt",
        gc.NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCHEMA,
        len(record),
        _sha(record),
        len(signature),
        _sha(signature),
        len(public_key),
        _sha(public_key),
    )
    updated_future = tuple(
        replacement_input if item.role == "global-consumption-receipt" else item
        for item in future
    )
    updated_references = tuple(
        replacement_reference if item.role == "global-consumption-receipt" else item
        for item in references
    )
    return replace(expected, future_requirements=updated_references), updated_future


def _rebind_global_consumption_request(
    expected: eb.Nano3FixtureEraseBoundaryExpectedBindings,
    future: Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
) -> Tuple[
    eb.Nano3FixtureEraseBoundaryExpectedBindings,
    Tuple[eb.Nano3EraseBoundaryFutureRawInput, ...],
]:
    references = expected.future_requirements
    by_role = {item.role: item for item in references}
    artifacts = {item.name: item for item in expected.artifacts}
    request_key = _key(26)
    authority_key = _key(27)
    issued_at = expected.safety.fresh_safety_acquired_at_utc
    request_expected = gr.Nano3GlobalConsumptionRequestV2ExpectedBindings(
        _uuid(88),
        _key_id(request_key),
        gc.Nano3GlobalConsumptionV2Trust(
            expected.trust_profile.profile_id,
            expected.trust_profile.revision,
            expected.trust_profile.trust_profile_sha256,
        ),
        gr.Nano3GlobalConsumptionRequestV2Authority(
            "dcent.nano3.production-consumption",
            "authority-primary-ca",
            _key_id(authority_key),
            _uuid(89),
            100,
            101,
            _sha("global-predecessor-receipt"),
        ),
        gc.Nano3GlobalConsumptionV2Session(
            expected.session.session_id,
            expected.session.campaign_id,
            expected.session.host_challenge,
            expected.session.operation_nonce,
        ),
        gc.Nano3GlobalConsumptionV2Target(
            expected.identity.operator_asset_id,
            expected.identity.manufacturer,
            expected.fingerprint.projection.model,
            expected.identity.hardware_revision,
            expected.identity.manufacturer_evidence_sha256,
            expected.fingerprint.projection.fingerprint_sha256,
        ),
        gc.Nano3GlobalConsumptionV2Bindings(
            by_role["release-manifest"].record_sha256,
            by_role["deployment-permit"].record_sha256,
            by_role["production-qualification"].record_sha256,
            by_role["protected-coexistence-proof"].record_sha256,
            artifacts["candidate-image"].sha256,
            artifacts["rollback-image"].sha256,
            expected.evidence.recovery_set_binding_sha256,
            expected.evidence.first_usb_sha256,
            expected.fingerprint.raw_record_sha256,
            expected.safety.fresh_safety_acquisition_sha256,
        ),
        gr.Nano3GlobalConsumptionRequestV2Intent(
            gr.NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_OPERATION,
            True,
            True,
            True,
            True,
            True,
        ),
        gr.Nano3GlobalConsumptionRequestV2Timing(issued_at, issued_at + 3),
    )
    record = gr.build_nano3_global_consumption_request_v2(
        expected_bindings=request_expected
    )
    signature = request_key.sign(record)
    public_key = _public(request_key)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "global-consumption-request",
        record,
        signature,
        public_key,
        request_expected,
    )
    replacement_reference = eb.Nano3EraseBoundaryFutureReference(
        "global-consumption-request",
        gr.NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCHEMA,
        len(record),
        _sha(record),
        len(signature),
        _sha(signature),
        len(public_key),
        _sha(public_key),
    )
    updated_future = tuple(
        replacement_input if item.role == "global-consumption-request" else item
        for item in future
    )
    updated_references = tuple(
        replacement_reference if item.role == "global-consumption-request" else item
        for item in references
    )
    return replace(expected, future_requirements=updated_references), updated_future


def test_valid_structural_boundary_is_explicitly_non_authorizing(
    bundle: BoundaryBundle,
) -> None:
    result = _verify(bundle)
    assert result.verification_scope == "structural-existing-schemas-only"
    assert result.runtime_admission == "blocked-required-future-schemas-unimplemented"
    assert result.device_contact == "none"
    assert result.live_usb_custody_verified is True
    for item in fields(result):
        if (
            item.type is bool
            or item.name.endswith(("_proven", "_verified"))
            or item.name.startswith("authorizes_")
        ) and item.name not in {
            "live_usb_custody_verified",
            "fresh_safety_signature_verified",
            "global_consumption_request_v2_verified",
            "global_consumption_v2_verified",
            "production_qualification_v2_verified",
            "protected_evidence_v2_verified",
            "fixture_run_receipt_v2_verified",
            "protected_proof_v3_verified",
            "release_v6_verified",
            "deployment_permit_v3_verified",
        }:
            assert getattr(result, item.name) is False
    assert not hasattr(result, "permit")
    assert not hasattr(result, "capability")


def test_exact_replay_remains_structural_and_non_authorizing(bundle: BoundaryBundle) -> None:
    first = _verify(bundle)
    second = _verify(bundle)
    assert first.boundary_sha256 == second.boundary_sha256
    assert second.counter_persistence_proven is False
    assert second.authorizes_erase is False


def test_release_manifest_requires_exact_independent_expected_bindings(
    bundle: BoundaryBundle,
) -> None:
    future = tuple(
        replace(item, expected_bindings=None)
        if item.role == "release-manifest"
        else item
        for item in bundle.future
    )
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="release manifest.*expected",
    ):
        _verify(bundle, future_inputs=future)


def test_release_manifest_outer_signature_is_verified_inside_composite(
    bundle: BoundaryBundle,
) -> None:
    release = next(item for item in bundle.future if item.role == "release-manifest")
    bad_signature = _key(20).sign(b"valid-signature-over-wrong-release")
    replacement_input = replace(release, signature=bad_signature)
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "release-manifest"
        ),
        signature_sha256=_sha(bad_signature),
    )
    future = tuple(
        replacement_input if item.role == "release-manifest" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference if item.role == "release-manifest" else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="release authority detached signature",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


@pytest.mark.parametrize("splice_kind", ("target", "physical-evidence"))
def test_fully_resigned_release_manifest_splice_is_rejected(
    bundle: BoundaryBundle,
    splice_kind: str,
) -> None:
    release = next(item for item in bundle.future if item.role == "release-manifest")
    release_expected = release.expected_bindings
    assert type(release_expected) is r6.K230ReleaseManifestV6ExpectedBindings
    if splice_kind == "target":
        changed = replace(
            release_expected,
            target=replace(release_expected.target, model="nano3-spliced"),
        )
    else:
        changed = replace(
            release_expected,
            physical_evidence=replace(
                release_expected.physical_evidence,
                thermal_soak_sha256=_sha("spliced-thermal-soak"),
            ),
        )
    expected, future, contact, first_usb = _cascade_release_change(bundle, changed)
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="release manifest differs from the exact pre-erase boundary",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            contact_inputs=contact,
            first_usb_inputs=first_usb,
            future_inputs=future,
        )


def test_deployment_permit_requires_exact_independent_expected_bindings(
    bundle: BoundaryBundle,
) -> None:
    future = tuple(
        replace(item, expected_bindings=None)
        if item.role == "deployment-permit"
        else item
        for item in bundle.future
    )
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="deployment permit.*expected",
    ):
        _verify(bundle, future_inputs=future)


def test_deployment_permit_outer_signature_is_verified_inside_composite(
    bundle: BoundaryBundle,
) -> None:
    permit = next(item for item in bundle.future if item.role == "deployment-permit")
    bad_signature = _key(21).sign(b"valid-signature-over-wrong-permit")
    replacement_input = replace(permit, signature=bad_signature)
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "deployment-permit"
        ),
        signature_sha256=_sha(bad_signature),
    )
    future = tuple(
        replacement_input if item.role == "deployment-permit" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference if item.role == "deployment-permit" else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="permit safety detached signature",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


@pytest.mark.parametrize("splice_kind", ("target", "fixture"))
def test_fully_resigned_deployment_permit_splice_is_rejected(
    bundle: BoundaryBundle,
    splice_kind: str,
) -> None:
    permit = next(item for item in bundle.future if item.role == "deployment-permit")
    permit_expected = permit.expected_bindings
    assert type(permit_expected) is p3.Nano3DeploymentPermitV3ExpectedBindings
    if splice_kind == "target":
        changed = replace(
            permit_expected,
            target=replace(permit_expected.target, model="nano3-spliced"),
        )
    else:
        changed = replace(
            permit_expected,
            fixture=replace(permit_expected.fixture, station_id="station-spliced"),
        )
    expected, future, contact, first_usb = _cascade_permit_change(bundle, changed)
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="deployment permit differs from the exact pre-erase boundary",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            contact_inputs=contact,
            first_usb_inputs=first_usb,
            future_inputs=future,
        )


def test_production_qualification_requires_exact_independent_expected_bindings(
    bundle: BoundaryBundle,
) -> None:
    future = tuple(
        replace(item, expected_bindings=None)
        if item.role == "production-qualification"
        else item
        for item in bundle.future
    )
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="production qualification.*expected",
    ):
        _verify(bundle, future_inputs=future)


def test_production_qualification_outer_signature_is_verified_inside_composite(
    bundle: BoundaryBundle,
) -> None:
    qualification = next(
        item for item in bundle.future if item.role == "production-qualification"
    )
    bad_signature = _key(22).sign(b"valid-signature-over-wrong-qualification")
    replacement_input = replace(qualification, signature=bad_signature)
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "production-qualification"
        ),
        signature_sha256=_sha(bad_signature),
    )
    future = tuple(
        replacement_input if item.role == "production-qualification" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference if item.role == "production-qualification" else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="safety authority detached signature",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


@pytest.mark.parametrize("splice_kind", ("target", "power-chain"))
def test_fully_resigned_production_qualification_splice_is_rejected(
    bundle: BoundaryBundle,
    splice_kind: str,
) -> None:
    qualification = next(
        item for item in bundle.future if item.role == "production-qualification"
    )
    qualification_expected = qualification.expected_bindings
    assert type(qualification_expected) is q2.Nano3ProductionQualificationV2ExpectedBindings
    if splice_kind == "target":
        changed = replace(
            qualification_expected,
            target=replace(qualification_expected.target, model="nano3-spliced"),
        )
    else:
        changed = replace(
            qualification_expected,
            power_chain=replace(
                qualification_expected.power_chain,
                fixture_id="fixture-spliced",
            ),
        )
    expected, future, contact, first_usb = _cascade_qualification_change(
        bundle,
        bundle.expected,
        changed,
    )
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="(deployment permit|production qualification) differs from the exact pre-erase boundary",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            contact_inputs=contact,
            first_usb_inputs=first_usb,
            future_inputs=future,
        )


def test_protected_evidence_requires_exact_independent_expected_bindings(
    bundle: BoundaryBundle,
) -> None:
    future = tuple(
        replace(item, expected_bindings=None)
        if item.role == "protected-coexistence-evidence"
        else item
        for item in bundle.future
    )
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="protected evidence.*expected",
    ):
        _verify(bundle, future_inputs=future)


def test_protected_evidence_signature_is_verified_inside_composite(
    bundle: BoundaryBundle,
) -> None:
    evidence = next(
        item
        for item in bundle.future
        if item.role == "protected-coexistence-evidence"
    )
    bad_signature = _key(23).sign(b"valid-signature-over-wrong-protected-evidence")
    replacement_input = replace(evidence, signature=bad_signature)
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "protected-coexistence-evidence"
        ),
        signature_sha256=_sha(bad_signature),
    )
    future = tuple(
        replacement_input
        if item.role == "protected-coexistence-evidence"
        else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference
        if item.role == "protected-coexistence-evidence"
        else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="evidence detached signature",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


def test_contact_v2_rejects_fully_resigned_protected_evidence_target_splice(
    bundle: BoundaryBundle,
) -> None:
    evidence = next(
        item
        for item in bundle.future
        if item.role == "protected-coexistence-evidence"
    )
    evidence_expected = evidence.expected_bindings
    assert type(evidence_expected) is pe2.Nano3ProtectedEvidenceV2ExpectedBindings
    changed = replace(
        evidence_expected,
        target=replace(
            evidence_expected.target,
            hardware_revision="nano3-pcb-spliced",
        ),
    )
    changed_record = pe2.build_nano3_protected_evidence_v2(
        expected_bindings=changed
    )
    changed_signature = _key(23).sign(changed_record)
    changed_public_key = _public(_key(23))
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "protected-coexistence-evidence",
        changed_record,
        changed_signature,
        changed_public_key,
        changed,
    )
    replacement_reference = eb.Nano3EraseBoundaryFutureReference(
        "protected-coexistence-evidence",
        pe2.NANO3_PROTECTED_EVIDENCE_V2_SCHEMA,
        len(changed_record),
        _sha(changed_record),
        len(changed_signature),
        _sha(changed_signature),
        len(changed_public_key),
        _sha(changed_public_key),
    )
    future = tuple(
        replacement_input
        if item.role == "protected-coexistence-evidence"
        else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference
        if item.role == "protected-coexistence-evidence"
        else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="artifact/future-reference joins differ",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


def test_protected_proof_requires_exact_independent_expected_bindings(
    bundle: BoundaryBundle,
) -> None:
    future = tuple(
        replace(item, expected_bindings=None)
        if item.role == "protected-coexistence-proof"
        else item
        for item in bundle.future
    )
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="protected proof.*expected",
    ):
        _verify(bundle, future_inputs=future)


def test_fixture_run_receipt_requires_exact_independent_expected_bindings(
    bundle: BoundaryBundle,
) -> None:
    future = tuple(
        replace(item, expected_bindings=None)
        if item.role == "fixture-run-receipt"
        else item
        for item in bundle.future
    )
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="fixture-run receipt.*expected",
    ):
        _verify(bundle, future_inputs=future)


def test_fixture_run_receipt_signature_is_verified_inside_composite(
    bundle: BoundaryBundle,
) -> None:
    receipt = next(
        item for item in bundle.future if item.role == "fixture-run-receipt"
    )
    bad_signature = _key(24).sign(b"valid-signature-over-wrong-run-receipt")
    replacement_input = replace(receipt, signature=bad_signature)
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "fixture-run-receipt"
        ),
        signature_sha256=_sha(bad_signature),
    )
    future = tuple(
        replacement_input if item.role == "fixture-run-receipt" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference if item.role == "fixture-run-receipt" else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="fixture-run receipt detached signature",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


def test_protected_proof_outer_signature_is_verified_inside_composite(
    bundle: BoundaryBundle,
) -> None:
    proof = next(
        item for item in bundle.future if item.role == "protected-coexistence-proof"
    )
    bad_signature = _key(25).sign(b"valid-signature-over-wrong-protected-proof")
    replacement_input = replace(proof, signature=bad_signature)
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "protected-coexistence-proof"
        ),
        signature_sha256=_sha(bad_signature),
    )
    future = tuple(
        replacement_input if item.role == "protected-coexistence-proof" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference
        if item.role == "protected-coexistence-proof"
        else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="protected-proof safety detached signature",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


@pytest.mark.parametrize("splice_kind", ("target", "qualified-envelope"))
def test_fully_resigned_protected_proof_splice_is_rejected(
    bundle: BoundaryBundle,
    splice_kind: str,
) -> None:
    proof = next(
        item for item in bundle.future if item.role == "protected-coexistence-proof"
    )
    proof_expected = proof.expected_bindings
    assert type(proof_expected) is pc3.Nano3ProtectedCoexistenceProofV3ExpectedBindings
    if splice_kind == "target":
        changed = replace(
            proof_expected,
            target=replace(proof_expected.target, hardware_revision="nano3-pcb-spliced"),
        )
    else:
        changed = replace(
            proof_expected,
            run_summary=replace(
                proof_expected.run_summary,
                outlet_temperature_millic=110_001,
            ),
        )
    expected, future, contact, first_usb = _cascade_protected_proof_change(
        bundle,
        changed,
    )
    record, signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="protected proof differs from the exact pre-erase boundary",
    ):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            contact_inputs=contact,
            first_usb_inputs=first_usb,
            future_inputs=future,
        )


def test_fresh_safety_requires_exact_independent_expected_bindings(
    bundle: BoundaryBundle,
) -> None:
    future = tuple(
        replace(item, expected_bindings=None)
        if item.role == "fresh-safety-acquisition"
        else item
        for item in bundle.future
    )
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="fresh-safety.*expected"):
        _verify(bundle, future_inputs=future)


def test_global_consumption_requires_exact_independent_expected_bindings(
    bundle: BoundaryBundle,
) -> None:
    future = tuple(
        replace(item, expected_bindings=None)
        if item.role == "global-consumption-receipt"
        else item
        for item in bundle.future
    )
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="global-consumption.*expected"):
        _verify(bundle, future_inputs=future)


def test_global_consumption_request_requires_exact_independent_expected_bindings(
    bundle: BoundaryBundle,
) -> None:
    future = tuple(
        replace(item, expected_bindings=None)
        if item.role == "global-consumption-request"
        else item
        for item in bundle.future
    )
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="global-consumption request.*expected",
    ):
        _verify(bundle, future_inputs=future)


def test_global_consumption_request_signature_is_verified_inside_composite(
    bundle: BoundaryBundle,
) -> None:
    request = next(
        item for item in bundle.future if item.role == "global-consumption-request"
    )
    bad_signature = _key(26).sign(b"valid-signature-over-wrong-request")
    replacement_input = replace(request, signature=bad_signature)
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "global-consumption-request"
        ),
        signature_sha256=_sha(bad_signature),
    )
    future = tuple(
        replacement_input if item.role == "global-consumption-request" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference if item.role == "global-consumption-request" else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="requester detached"):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


def test_fully_resigned_request_receipt_target_splice_is_rejected(
    bundle: BoundaryBundle,
) -> None:
    request = next(
        item for item in bundle.future if item.role == "global-consumption-request"
    )
    old_request_expected = request.expected_bindings
    assert type(old_request_expected) is gr.Nano3GlobalConsumptionRequestV2ExpectedBindings
    changed_request_expected = replace(
        old_request_expected,
        target=replace(old_request_expected.target, hardware_revision="nano3-rev-spliced"),
    )
    request_record = gr.build_nano3_global_consumption_request_v2(
        expected_bindings=changed_request_expected
    )
    request_signature = _key(26).sign(request_record)
    request_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "global-consumption-request"
        ),
        record_size_bytes=len(request_record),
        record_sha256=_sha(request_record),
        signature_sha256=_sha(request_signature),
    )
    request_input = replace(
        request,
        record_bytes=request_record,
        signature=request_signature,
        expected_bindings=changed_request_expected,
    )

    receipt = next(
        item for item in bundle.future if item.role == "global-consumption-receipt"
    )
    old_receipt_expected = receipt.expected_bindings
    assert type(old_receipt_expected) is gc.Nano3GlobalConsumptionV2ExpectedBindings
    changed_receipt_expected = replace(
        old_receipt_expected,
        request_sha256=request_reference.record_sha256,
        target=changed_request_expected.target,
    )
    receipt_record = gc.build_nano3_global_consumption_receipt_v2(
        expected_bindings=changed_receipt_expected
    )
    receipt_signature = _key(27).sign(receipt_record)
    receipt_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "global-consumption-receipt"
        ),
        record_size_bytes=len(receipt_record),
        record_sha256=_sha(receipt_record),
        signature_sha256=_sha(receipt_signature),
    )
    receipt_input = replace(
        receipt,
        record_bytes=receipt_record,
        signature=receipt_signature,
        expected_bindings=changed_receipt_expected,
    )
    future = tuple(
        request_input
        if item.role == "global-consumption-request"
        else receipt_input
        if item.role == "global-consumption-receipt"
        else item
        for item in bundle.future
    )
    references = tuple(
        request_reference
        if item.role == "global-consumption-request"
        else receipt_reference
        if item.role == "global-consumption-receipt"
        else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    expected, future = _rebind_live_usb(expected, future)
    boundary_record, boundary_signature = _signed_expected(expected)
    with pytest.raises(
        eb.Nano3FixtureEraseBoundaryError,
        match="global-consumption request.*exact",
    ):
        _verify(
            bundle,
            record_bytes=boundary_record,
            signature=boundary_signature,
            expected_bindings=expected,
            future_inputs=future,
        )


def test_global_consumption_signature_is_verified_inside_composite(
    bundle: BoundaryBundle,
) -> None:
    global_input = next(
        item for item in bundle.future if item.role == "global-consumption-receipt"
    )
    bad_signature = _key(27).sign(b"valid-signature-over-wrong-global-record")
    replacement_input = replace(global_input, signature=bad_signature)
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "global-consumption-receipt"
        ),
        signature_sha256=_sha(bad_signature),
    )
    future = tuple(
        replacement_input if item.role == "global-consumption-receipt" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference if item.role == "global-consumption-receipt" else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="global authority detached"):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


def test_validly_resigned_global_consumption_artifact_splice_is_rejected(
    bundle: BoundaryBundle,
) -> None:
    global_input = next(
        item for item in bundle.future if item.role == "global-consumption-receipt"
    )
    old_expected = global_input.expected_bindings
    assert type(old_expected) is gc.Nano3GlobalConsumptionV2ExpectedBindings
    changed_expected = replace(
        old_expected,
        bindings=replace(
            old_expected.bindings,
            candidate_image_sha256=_sha("spliced-global-candidate"),
        ),
    )
    record = gc.build_nano3_global_consumption_receipt_v2(
        expected_bindings=changed_expected
    )
    outer_signature = _key(27).sign(record)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "global-consumption-receipt",
        record,
        outer_signature,
        global_input.public_key,
        changed_expected,
    )
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "global-consumption-receipt"
        ),
        record_size_bytes=len(record),
        record_sha256=_sha(record),
        signature_sha256=_sha(outer_signature),
    )
    future = tuple(
        replacement_input if item.role == "global-consumption-receipt" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference if item.role == "global-consumption-receipt" else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    expected, future = _rebind_live_usb(expected, future)
    boundary_record, boundary_signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="global-consumption.*exact"):
        _verify(
            bundle,
            record_bytes=boundary_record,
            signature=boundary_signature,
            expected_bindings=expected,
            future_inputs=future,
        )


def test_fresh_safety_outer_signature_is_verified_inside_composite(
    bundle: BoundaryBundle,
) -> None:
    fresh = next(item for item in bundle.future if item.role == "fresh-safety-acquisition")
    bad_signature = _key(28).sign(b"valid-signature-over-wrong-record")
    replacement_input = replace(fresh, signature=bad_signature)
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "fresh-safety-acquisition"
        ),
        signature_sha256=_sha(bad_signature),
    )
    future = tuple(
        replacement_input if item.role == "fresh-safety-acquisition" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference if item.role == "fresh-safety-acquisition" else item
        for item in bundle.expected.future_requirements
    )
    expected = replace(bundle.expected, future_requirements=references)
    record, signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="acquisition detached signature"):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


def test_validly_resigned_fresh_safety_topology_splice_is_rejected(
    bundle: BoundaryBundle,
) -> None:
    fresh = next(item for item in bundle.future if item.role == "fresh-safety-acquisition")
    old_expected = fresh.expected_bindings
    assert type(old_expected) is fs.Nano3FixtureFreshSafetyExpectedBindings
    changed_expected = replace(
        old_expected,
        bindings=replace(old_expected.bindings, topology_binding_sha256=_sha("spliced-path")),
    )
    parsed = fs.parse_nano3_fixture_fresh_safety_acquisition(fresh.record_bytes)
    record = fs.build_nano3_fixture_fresh_safety_acquisition(
        expected_bindings=changed_expected,
        measurement_signature=bytes.fromhex(parsed.measurement_proof.signature_hex),
        measurement_public_key=bytes.fromhex(parsed.measurement_proof.public_key_hex),
    )
    outer_signature = _key(28).sign(record)
    replacement_input = eb.Nano3EraseBoundaryFutureRawInput(
        "fresh-safety-acquisition",
        record,
        outer_signature,
        fresh.public_key,
        changed_expected,
    )
    replacement_reference = replace(
        next(
            item
            for item in bundle.expected.future_requirements
            if item.role == "fresh-safety-acquisition"
        ),
        record_size_bytes=len(record),
        record_sha256=_sha(record),
        signature_sha256=_sha(outer_signature),
    )
    future = tuple(
        replacement_input if item.role == "fresh-safety-acquisition" else item
        for item in bundle.future
    )
    references = tuple(
        replacement_reference if item.role == "fresh-safety-acquisition" else item
        for item in bundle.expected.future_requirements
    )
    safety = replace(
        bundle.expected.safety,
        fresh_safety_acquisition_sha256=replacement_reference.record_sha256,
    )
    expected = replace(
        bundle.expected,
        safety=safety,
        future_requirements=references,
    )
    expected, future = _rebind_global_consumption(expected, future)
    expected, future = _rebind_live_usb(expected, future)
    boundary_record, boundary_signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="fresh-safety.*exact"):
        _verify(
            bundle,
            record_bytes=boundary_record,
            signature=boundary_signature,
            expected_bindings=expected,
            future_inputs=future,
        )


def test_boundary_signature_and_role_key_confusion_fail(bundle: BoundaryBundle) -> None:
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="signature"):
        _verify(bundle, signature=b"\x00" * 64)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="pins"):
        _verify(bundle, observer_public_key=_public(_key(99)))


@pytest.mark.parametrize(
    ("now", "message"),
    (
        (VERIFY_AT + 5, "chronology"),
        (VERIFY_AT + 4, "fingerprint age"),
    ),
)
def test_expiry_and_live_fingerprint_age_are_half_open(
    bundle: BoundaryBundle, now: int, message: str
) -> None:
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match=message):
        _verify(bundle, verification_time_utc=now)


def test_identity_public_key_forgery_is_rejected_before_signature_use(
    bundle: BoundaryBundle,
) -> None:
    identity_key = b"\x01" + b"\x00" * 31
    observer = replace(
        bundle.expected.trust_profile.observer,
        key_id="ed25519-sha256:" + _sha(identity_key),
        public_key_sha256=_sha(identity_key),
    )
    trust = replace(
        bundle.expected.trust_profile,
        observer=observer,
        role_key_bindings_sha256=eb._role_key_bindings_sha256(
            bundle.contact.expected_bindings,
            _sha(bundle.first_usb.public_key),
            observer,
            bundle.expected.future_requirements,
        ),
        trust_profile_sha256="0" * 64,
    )
    trust = replace(
        trust,
        trust_profile_sha256=eb.compute_nano3_fixture_erase_boundary_trust_profile_sha256(trust),
    )
    base_expected = replace(bundle.expected, trust_profile=trust)
    qualification = next(
        item for item in bundle.future if item.role == "production-qualification"
    )
    qualification_expected = qualification.expected_bindings
    assert type(qualification_expected) is q2.Nano3ProductionQualificationV2ExpectedBindings
    qualification_expected = replace(
        qualification_expected,
        trust=replace(
            qualification_expected.trust,
            admitted_erase_trust_profile_sha256=trust.trust_profile_sha256,
        ),
    )
    expected, future, contact, first_usb = _cascade_qualification_change(
        bundle,
        base_expected,
        qualification_expected,
    )
    record = eb.build_nano3_fixture_erase_boundary(expected_bindings=expected)
    # R=identity, S=0 is the classic identity-key universal Ed25519 forgery.
    forged_signature = identity_key + b"\x00" * 32
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="small-order"):
        eb._validate_ed25519_public_encoding(identity_key, "forged observer")
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="deployment permit"):
        _verify(
            bundle,
            record_bytes=record,
            signature=forged_signature,
            observer_public_key=identity_key,
            expected_bindings=expected,
            contact_inputs=contact,
            first_usb_inputs=first_usb,
            future_inputs=future,
        )


def test_mixed_order_ed25519_encoding_is_rejected() -> None:
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="prime-order"):
        eb._validate_ed25519_public_encoding(_mixed_order_encoding(90), "mixed-order test key")


@pytest.mark.parametrize(
    ("bad_signature", "message"),
    (
        (
            lambda signature: (
                signature[:32]
                + (int.from_bytes(signature[32:], "little") + eb._ED25519_SUBGROUP_ORDER).to_bytes(
                    32, "little"
                )
            ),
            "S scalar",
        ),
        (lambda signature: b"\x01" + b"\x00" * 31 + signature[32:], "small-order"),
        (lambda signature: _mixed_order_encoding(91) + signature[32:], "prime-order"),
    ),
    ids=("noncanonical-s", "identity-r", "mixed-order-r"),
)
def test_boundary_signature_encoding_is_strictly_admitted_before_provider(
    bundle: BoundaryBundle, bad_signature: object, message: str
) -> None:
    transform = bad_signature
    assert callable(transform)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match=message):
        _verify(bundle, signature=transform(bundle.signature))


def test_claimed_permit_must_have_full_300_seconds_remaining(
    bundle: BoundaryBundle,
) -> None:
    expected = replace(
        bundle.expected,
        timing=replace(
            bundle.expected.timing,
            claimed_permit_expires_at_utc=VERIFY_AT + 299,
        ),
    )
    record, signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="below 300"):
        _verify(
            bundle,
            expected_bindings=expected,
            record_bytes=record,
            signature=signature,
        )


def test_post_first_usb_safety_age_is_strictly_below_two_seconds(
    bundle: BoundaryBundle,
) -> None:
    fingerprint = replace(bundle.expected.fingerprint, observed_at_utc=NOW)
    safety = replace(bundle.expected.safety, fresh_safety_acquired_at_utc=NOW)
    usb = replace(bundle.expected.usb, topology_binding_sha256="0" * 64)
    usb = replace(
        usb,
        topology_binding_sha256=eb.compute_nano3_fixture_erase_boundary_topology_sha256(
            usb,
            bundle.expected.session,
            bundle.expected.evidence.first_usb_sha256,
            fingerprint,
        ),
    )
    expected = replace(bundle.expected, fingerprint=fingerprint, safety=safety, usb=usb)
    expected, future = _rebind_fresh_safety(expected, bundle.future)
    expected, future = _rebind_global_consumption(expected, future)
    expected, future = _rebind_live_usb(expected, future)
    record, signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="below two"):
        _verify(
            bundle,
            expected_bindings=expected,
            record_bytes=record,
            signature=signature,
            future_inputs=future,
        )


def test_fresh_safety_claim_cannot_precede_live_fingerprint(
    bundle: BoundaryBundle,
) -> None:
    safety = replace(bundle.expected.safety, fresh_safety_acquired_at_utc=NOW)
    expected = replace(bundle.expected, safety=safety)
    expected, future = _rebind_fresh_safety(expected, bundle.future)
    expected, future = _rebind_global_consumption(expected, future)
    expected, future = _rebind_live_usb(expected, future)
    record, signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="chronology"):
        _verify(
            bundle,
            expected_bindings=expected,
            record_bytes=record,
            signature=signature,
            future_inputs=future,
        )


def test_candidate_write_payload_is_derived_from_exact_source_span(
    bundle: BoundaryBundle,
) -> None:
    bad_write = replace(bundle.expected.plan.writes[0], payload_sha256=_sha("spliced-payload"))
    plan = replace(
        bundle.expected.plan,
        writes=(bad_write, bundle.expected.plan.writes[1]),
        plan_sha256="0" * 64,
    )
    plan = replace(
        plan,
        plan_sha256=eb.compute_nano3_fixture_erase_boundary_plan_sha256(plan),
    )
    expected = replace(bundle.expected, plan=plan)
    record, signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="derive from exact"):
        _verify(
            bundle,
            expected_bindings=expected,
            record_bytes=record,
            signature=signature,
        )


def test_any_candidate_byte_change_fails_exact_artifact_binding(
    bundle: BoundaryBundle,
) -> None:
    candidate = b"X" + bundle.candidate[1:]
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="size/hash"):
        _verify(bundle, candidate_image_bytes=candidate)


def test_candidate_has_no_unreferenced_prefix_gap_or_suffix(bundle: BoundaryBundle) -> None:
    root = _object(bundle.record)
    artifacts = root["artifacts"]
    assert isinstance(artifacts, list) and isinstance(artifacts[0], dict)
    artifacts[0]["size_bytes"] += 1
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="exactly the two"):
        eb.parse_nano3_fixture_erase_boundary(_canonical(root))


def test_trust_profile_id_and_revision_are_pinned(bundle: BoundaryBundle) -> None:
    trust = replace(
        bundle.expected.trust_profile,
        profile_id="alternate-trust-profile",
        trust_profile_sha256="0" * 64,
    )
    trust = replace(
        trust,
        trust_profile_sha256=eb.compute_nano3_fixture_erase_boundary_trust_profile_sha256(trust),
    )
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="pinned v2"):
        eb.build_nano3_fixture_erase_boundary(
            expected_bindings=replace(bundle.expected, trust_profile=trust)
        )


@pytest.mark.parametrize(
    ("path", "value", "message"),
    (
        (("schema",), "dcent.nano3.fixture-erase-boundary.v1", "exact v2"),
        (("timing", "expires_at_utc"), VERIFY_AT + 6, "TTL"),
        (("usb", "port_numbers"), [], "port path"),
        (("plan", "writes", 0, "order"), 1, "write plan"),
        (("plan", "writes", 0, "source_offset"), ROOTFS_SIZE, "write plan"),
        (("plan", "writes", 0, "offset"), 0x07F00000, "capacity"),
        (("counter", "current_counter"), 999, "exactly once"),
        (
            ("fingerprint", "projection", "windows", 0, "sha256"),
            _sha("fake-window"),
            "not pinned",
        ),
        (
            ("fingerprint", "projection", "accepted_revision"),
            "fake-revision-r1",
            "not pinned",
        ),
    ),
)
def test_parser_rejects_schema_plan_topology_and_fingerprint_downgrades(
    bundle: BoundaryBundle, path: Tuple[object, ...], value: object, message: str
) -> None:
    root: object = _object(bundle.record)
    cursor = root
    for part in path[:-1]:
        assert isinstance(cursor, (dict, list))
        cursor = cursor[part]  # type: ignore[index]
    assert isinstance(cursor, (dict, list))
    cursor[path[-1]] = value  # type: ignore[index]
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match=message):
        eb.parse_nano3_fixture_erase_boundary(_canonical(root))  # type: ignore[arg-type]


def test_future_schema_downgrade_is_explicitly_rejected_before_hash_or_crypto(
    bundle: BoundaryBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    legacy_raw = _canonical({"schema": "dcent.k230.release-manifest.v5"})
    future = (
        replace(bundle.future[0], record_bytes=legacy_raw),
        *bundle.future[1:],
    )

    class ForbiddenCrypto:
        @staticmethod
        def from_public_bytes(_value: bytes) -> object:
            raise AssertionError("crypto must not run before all raw parsing")

    monkeypatch.setattr(eb, "Ed25519PublicKey", ForbiddenCrypto)
    monkeypatch.setattr(
        eb,
        "_validate_ed25519_public_encoding",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("curve admission must follow all raw parsing")
        ),
    )
    monkeypatch.setattr(
        eb,
        "_validate_ed25519_signature_encoding",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("signature admission must follow all raw parsing")
        ),
    )
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="rejected legacy"):
        _verify(bundle, future_inputs=future)


def test_malformed_last_future_record_is_rejected_before_any_crypto(
    bundle: BoundaryBundle, monkeypatch: pytest.MonkeyPatch
) -> None:
    future = (*bundle.future[:-1], replace(bundle.future[-1], record_bytes=b"{"))

    class ForbiddenCrypto:
        @staticmethod
        def from_public_bytes(_value: bytes) -> object:
            raise AssertionError("crypto must not run before all raw parsing")

    monkeypatch.setattr(eb, "Ed25519PublicKey", ForbiddenCrypto)
    monkeypatch.setattr(
        eb,
        "_validate_ed25519_public_encoding",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("curve admission must follow all raw parsing")
        ),
    )
    monkeypatch.setattr(
        eb,
        "_validate_ed25519_signature_encoding",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("signature admission must follow all raw parsing")
        ),
    )
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="cannot parse"):
        _verify(bundle, future_inputs=future)


@pytest.mark.parametrize(
    "raw",
    (
        b'{"schema":"dcent.nano3.fixture-erase-boundary.v2","schema":"x"}\n',
        b"{}",
        b'{"n":1.0}\n',
        b' {"n":1}\n',
        b"[[]]\n",
    ),
)
def test_canonical_parser_rejects_duplicate_noninteger_noncanonical_and_oversize(
    raw: bytes,
) -> None:
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError):
        eb.parse_nano3_fixture_erase_boundary(raw)


def test_canonical_parser_rejects_oversize_without_large_pytest_parameter_id() -> None:
    raw = b"{" + b'"x":"' + b"a" * eb.NANO3_FIXTURE_ERASE_BOUNDARY_MAX_RECORD_BYTES + b'"}\n'
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="bounded"):
        eb.parse_nano3_fixture_erase_boundary(raw)


def test_counter_checkpoint_reuse_is_rejected(bundle: BoundaryBundle) -> None:
    root = _object(bundle.record)
    counter = root["counter"]
    assert isinstance(counter, dict)
    counter["current_checkpoint_id"] = counter["predecessor_checkpoint_id"]
    counter["current_checkpoint_sha256"] = counter["predecessor_checkpoint_sha256"]
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="checkpoint"):
        eb.parse_nano3_fixture_erase_boundary(_canonical(root))


def test_usb_topology_splice_fails_recomputed_join(bundle: BoundaryBundle) -> None:
    root = _object(bundle.record)
    usb = root["usb"]
    assert isinstance(usb, dict)
    usb["port_numbers"] = [2, 4]
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="topology"):
        eb.parse_nano3_fixture_erase_boundary(_canonical(root))


def test_usb_custody_session_must_equal_the_joined_session(bundle: BoundaryBundle) -> None:
    usb = replace(
        bundle.expected.usb,
        custody_session_id=_uuid(999),
        topology_binding_sha256="0" * 64,
    )
    usb = replace(
        usb,
        topology_binding_sha256=eb.compute_nano3_fixture_erase_boundary_topology_sha256(
            usb,
            bundle.expected.session,
            bundle.expected.evidence.first_usb_sha256,
            bundle.expected.fingerprint,
        ),
    )
    expected = replace(bundle.expected, usb=usb)
    expected, future = _rebind_fresh_safety(expected, bundle.future)
    expected, future = _rebind_global_consumption(expected, future)
    expected, future = _rebind_live_usb(expected, future)
    record, signature = _signed_expected(expected)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="topology claim was spliced"):
        _verify(
            bundle,
            record_bytes=record,
            signature=signature,
            expected_bindings=expected,
            future_inputs=future,
        )


@pytest.mark.parametrize(
    "fields_to_extend",
    (
        ("recovery_medium_evidence_bytes",),
        ("recovery_medium_evidence_signatures",),
        ("recovery_medium_evidence_public_keys",),
        (
            "recovery_medium_evidence_bytes",
            "recovery_medium_evidence_signatures",
            "recovery_medium_evidence_public_keys",
        ),
    ),
)
def test_recovery_evidence_cardinality_fails_before_raw_parsing_or_crypto(
    bundle: BoundaryBundle,
    fields_to_extend: Tuple[str, ...],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    replacements = {}
    for field in fields_to_extend:
        values = getattr(bundle.contact, field)
        replacements[field] = (*values, values[-1])
    contact = replace(bundle.contact, **replacements)

    monkeypatch.setattr(
        eb,
        "parse_nano3_fixture_contact_evidence",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("raw evidence parsing must follow cardinality validation")
        ),
    )
    monkeypatch.setattr(
        eb,
        "_validate_ed25519_public_encoding",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("curve admission must follow cardinality validation")
        ),
    )
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError, match="exactly two aligned"):
        _verify(bundle, contact_inputs=contact)


def test_first_usb_record_splice_is_hash_bound(bundle: BoundaryBundle) -> None:
    record = bundle.first_usb.record_bytes + b"\n"
    first_usb = replace(bundle.first_usb, record_bytes=record)
    with pytest.raises(eb.Nano3FixtureEraseBoundaryError):
        _verify(bundle, first_usb_inputs=first_usb)
