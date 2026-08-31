# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import copy
import hashlib
import inspect
import json
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

import dcent_toolbox.core.nano3_fixture_first_usb as first_usb

from dcent_toolbox.core.k230_fingerprint import (
    FINGERPRINT_SCHEMA,
    K230_FINGERPRINT_PROFILES,
    TRUSTED_READ_LBA_LOADER_SHA256,
    _fingerprint_digest,
)
from dcent_toolbox.core.nano3_fixture_first_usb import (
    MAX_NANO3_FIXTURE_FIRST_USB_RECORD_BYTES,
    NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_METHOD,
    NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_PREIMAGE_SCOPE,
    NANO3_FIXTURE_FIRST_USB_IDENTITY_ASSURANCE,
    NANO3_FIXTURE_FIRST_USB_IDENTITY_ORIGIN,
    NANO3_FIXTURE_FIRST_USB_LABEL_CORRELATION_SCHEMA,
    NANO3_FIXTURE_FIRST_USB_MANUFACTURER_EVIDENCE_METHOD,
    NANO3_FIXTURE_FIRST_USB_OBSERVATION_SCHEMA,
    NANO3_FIXTURE_FIRST_USB_SIGNER_PURPOSE,
    NANO3_FIXTURE_FIRST_USB_SIGNER_ROLE,
    Nano3FirstUsbCounter,
    Nano3FirstUsbFingerprintProjection,
    Nano3FirstUsbFingerprintWindow,
    Nano3FirstUsbFixtureIdentity,
    Nano3FirstUsbReleaseBindings,
    Nano3FirstUsbSession,
    Nano3FirstUsbTargetIdentity,
    Nano3FirstUsbTiming,
    Nano3FirstUsbTopology,
    Nano3FixtureFirstUsbError,
    Nano3FixtureFirstUsbExpectedBindings,
    Nano3FixtureFirstUsbObservationFacts,
    canonical_k230_fingerprint_projection_bytes,
    canonical_nano3_fixture_label_correlation_bytes,
    canonical_nano3_fixture_first_usb_observation_bytes,
    compute_k230_fingerprint_projection_sha256,
    compute_nano3_fixture_label_correlation_sha256,
    parse_nano3_fixture_first_usb_observation,
    verify_nano3_fixture_first_usb_observation,
)
from dcent_toolbox.transport.k230_kburn import (
    K230_PID,
    K230_VID,
    MEDIUM_SPI_NAND,
    K230DeviceInfo,
)


ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493
MIXED_ORDER_POINT = bytes.fromhex(
    "998b978783ff63c9d999815d79938d308f255c0578586c297bdcf8d4eb99118a"
)


def _hash(character: str) -> str:
    return character * 64


def _fixture_key() -> tuple[Ed25519PrivateKey, bytes, str]:
    private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    key_id = "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()
    return private_key, public_key, key_id


def _fingerprint() -> Nano3FirstUsbFingerprintProjection:
    profile = K230_FINGERPRINT_PROFILES["nano3"]
    accepted = profile.accepted_revisions[0]
    accepted_hashes = dict(accepted.window_sha256)
    windows = tuple(
        Nano3FirstUsbFingerprintWindow(
            window.name,
            window.offset,
            window.size,
            accepted_hashes[window.name],
        )
        for window in profile.windows
    )
    projection = Nano3FirstUsbFingerprintProjection(
        schema=FINGERPRINT_SCHEMA,
        model="nano3",
        profile_revision=profile.profile_revision,
        verdict="accepted_stock_revision",
        accepted_revision=accepted.key,
        fingerprint_sha256=_hash("f"),
        capacity=profile.capacity,
        block_size=profile.block_sizes[0],
        erase_size=profile.erase_sizes[0],
        media_type=MEDIUM_SPI_NAND,
        bytes_read=sum(window.size for window in windows),
        windows=windows,
    )
    return replace(
        projection,
        fingerprint_sha256=compute_k230_fingerprint_projection_sha256(projection),
    )


def _expected() -> Nano3FixtureFirstUsbExpectedBindings:
    _, _, key_id = _fixture_key()
    profile = K230_FINGERPRINT_PROFILES["nano3"]
    fixture = Nano3FirstUsbFixtureIdentity(
        fixture_id="fixture-nano3-01",
        fixture_hardware_revision="fixture-hw-r1",
        fixture_firmware_sha256=_hash("b"),
        station_id="station-01",
        station_firmware_sha256=_hash("c"),
        controller_id="controller-01",
        controller_firmware_sha256=_hash("d"),
        fixture_key_id=key_id,
    )
    target = Nano3FirstUsbTargetIdentity(
        model="nano3",
        profile_revision=profile.profile_revision,
        hardware_revision="nano3-hw-r1",
        operator_asset_id="operator-unit-0001",
        manufacturer="Canaan",
        manufacturer_evidence_method=NANO3_FIXTURE_FIRST_USB_MANUFACTURER_EVIDENCE_METHOD,
        manufacturer_evidence_sha256=_hash("e"),
        identity_origin=NANO3_FIXTURE_FIRST_USB_IDENTITY_ORIGIN,
        identity_assurance=NANO3_FIXTURE_FIRST_USB_IDENTITY_ASSURANCE,
        device_identity_method=NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_METHOD,
        device_identity_preimage_scope=NANO3_FIXTURE_FIRST_USB_DEVICE_IDENTITY_PREIMAGE_SCOPE,
        device_identity_digest="",
    )
    target = replace(
        target,
        device_identity_digest=compute_nano3_fixture_label_correlation_sha256(fixture, target),
    )
    return Nano3FixtureFirstUsbExpectedBindings(
        observation_id="22222222-2222-4222-8222-222222222222",
        session=Nano3FirstUsbSession(
            session_id="11111111-1111-4111-8111-111111111111",
            host_challenge=_hash("a"),
        ),
        fixture=fixture,
        target=target,
        usb=Nano3FirstUsbTopology(
            vid=K230_VID,
            pid=K230_PID,
            bus=3,
            port_numbers=(2, 4),
            loader_sha256=TRUSTED_READ_LBA_LOADER_SHA256,
        ),
        bindings=Nano3FirstUsbReleaseBindings(
            manifest_sha256=_hash("1"),
            image_sha256=_hash("2"),
            rollback_sha256=_hash("3"),
            recovery_set_binding_sha256=_hash("4"),
            permit_sha256=_hash("5"),
            operation_nonce=_hash("6"),
            contact_readiness_sha256=_hash("7"),
        ),
        fingerprint=_fingerprint(),
        counter=Nano3FirstUsbCounter(
            counter_domain="fixture-nano3-first-usb-v1",
            predecessor_counter=40,
            observation_counter=41,
        ),
        timing=Nano3FirstUsbTiming(
            issued_at_utc=1_800_000_000,
            observed_at_utc=1_800_000_002,
            expires_at_utc=1_800_000_029,
        ),
    )


def _record(expected: Nano3FixtureFirstUsbExpectedBindings) -> dict:
    fingerprint = expected.fingerprint
    return {
        "schema": NANO3_FIXTURE_FIRST_USB_OBSERVATION_SCHEMA,
        "observation_id": expected.observation_id,
        "session": {
            "session_id": expected.session.session_id,
            "host_challenge": expected.session.host_challenge,
        },
        "fixture": dict(expected.fixture.__dict__),
        "target": dict(expected.target.__dict__),
        "usb": {
            "vid": expected.usb.vid,
            "pid": expected.usb.pid,
            "bus": expected.usb.bus,
            "port_numbers": list(expected.usb.port_numbers),
            "loader_sha256": expected.usb.loader_sha256,
        },
        "bindings": dict(expected.bindings.__dict__),
        "fingerprint": {
            "schema": fingerprint.schema,
            "model": fingerprint.model,
            "profile_revision": fingerprint.profile_revision,
            "verdict": fingerprint.verdict,
            "accepted_revision": fingerprint.accepted_revision,
            "fingerprint_sha256": fingerprint.fingerprint_sha256,
            "geometry": {
                "capacity": fingerprint.capacity,
                "block_size": fingerprint.block_size,
                "erase_size": fingerprint.erase_size,
                "media_type": fingerprint.media_type,
            },
            "bytes_read": fingerprint.bytes_read,
            "windows": [dict(window.__dict__) for window in fingerprint.windows],
        },
        "counter": dict(expected.counter.__dict__),
        "timing": dict(expected.timing.__dict__),
        "signer": {
            "algorithm": "ed25519",
            "fixture_key_id": expected.fixture.fixture_key_id,
            "detached": True,
            "role": NANO3_FIXTURE_FIRST_USB_SIGNER_ROLE,
            "purpose": NANO3_FIXTURE_FIRST_USB_SIGNER_PURPOSE,
        },
    }


def _signed(
    expected: Nano3FixtureFirstUsbExpectedBindings,
) -> tuple[bytes, bytes, bytes]:
    private_key, public_key, _ = _fixture_key()
    record_bytes = canonical_nano3_fixture_first_usb_observation_bytes(_record(expected))
    return record_bytes, private_key.sign(record_bytes), public_key


def _expected_for_public_key(public_key: bytes) -> Nano3FixtureFirstUsbExpectedBindings:
    expected = _expected()
    key_id = "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()
    return replace(
        expected,
        fixture=replace(expected.fixture, fixture_key_id=key_id),
    )


def _refresh_fingerprint_digest(record: dict) -> None:
    fingerprint = record["fingerprint"]
    preimage = {
        "schema": fingerprint["schema"],
        "model": fingerprint["model"],
        "profile_revision": fingerprint["profile_revision"],
        "geometry": fingerprint["geometry"],
        "windows": fingerprint["windows"],
    }
    canonical = json.dumps(preimage, sort_keys=True, separators=(",", ":")).encode()
    fingerprint["fingerprint_sha256"] = hashlib.sha256(canonical).hexdigest()


def _refresh_fixture_label_correlation_digest(record: dict) -> None:
    preimage = {
        "schema": NANO3_FIXTURE_FIRST_USB_LABEL_CORRELATION_SCHEMA,
        "fixture": {
            "fixture_id": record["fixture"]["fixture_id"],
            "station_id": record["fixture"]["station_id"],
            "controller_id": record["fixture"]["controller_id"],
        },
        "target": {
            "model": record["target"]["model"],
            "profile_revision": record["target"]["profile_revision"],
            "hardware_revision": record["target"]["hardware_revision"],
            "operator_asset_id": record["target"]["operator_asset_id"],
            "manufacturer": record["target"]["manufacturer"],
            "manufacturer_evidence_method": record["target"]["manufacturer_evidence_method"],
            "manufacturer_evidence_sha256": record["target"]["manufacturer_evidence_sha256"],
        },
    }
    canonical = json.dumps(preimage, sort_keys=True, separators=(",", ":")).encode()
    record["target"]["device_identity_digest"] = hashlib.sha256(canonical).hexdigest()


def _assert_parse_rejected(record: dict, match: str | None = None) -> None:
    record_bytes = canonical_nano3_fixture_first_usb_observation_bytes(record)
    with pytest.raises(Nano3FixtureFirstUsbError, match=match):
        parse_nano3_fixture_first_usb_observation(record_bytes)


def test_valid_observation_returns_only_non_authorizing_facts() -> None:
    expected = _expected()
    record_bytes, signature, public_key = _signed(expected)

    facts = verify_nano3_fixture_first_usb_observation(
        record_bytes=record_bytes,
        signature=signature,
        fixture_public_key=public_key,
        expected_bindings=expected,
        verification_time_utc=1_800_000_004,
    )

    assert facts.observation == parse_nano3_fixture_first_usb_observation(record_bytes)
    assert facts.observation_sha256 == hashlib.sha256(record_bytes).hexdigest()
    assert facts.fixture_public_key_sha256 == hashlib.sha256(public_key).hexdigest()
    assert facts.measurement_origin == "fixture-signed-observation"
    assert facts.trusted_time_proven is False
    assert facts.counter_persistence_proven is False
    assert facts.durable_predecessor_verified is False
    assert facts.cryptographic_unit_identity_proven is False
    assert facts.physical_identity_proven is False
    assert facts.physical_usb_topology_proven is False
    assert facts.manufacturer_evidence_reverified is False
    assert facts.raw_bound_artifacts_reverified is False
    assert facts.fixture_label_correlation_physically_proven is False
    assert facts.device_contact_proven is False
    assert facts.erase_proven is False
    assert facts.persistent_media_mutation_proven is False
    assert facts.authorizes_device_contact is False
    assert facts.authorizes_erase is False
    assert facts.authorizes_mutation is False
    assert facts.device_contact == "none"


def test_result_authority_claims_are_not_constructor_arguments() -> None:
    parameters = inspect.signature(Nano3FixtureFirstUsbObservationFacts).parameters
    for name in (
        "trusted_time_proven",
        "counter_persistence_proven",
        "durable_predecessor_verified",
        "cryptographic_unit_identity_proven",
        "physical_identity_proven",
        "physical_usb_topology_proven",
        "manufacturer_evidence_reverified",
        "raw_bound_artifacts_reverified",
        "fixture_label_correlation_physically_proven",
        "device_contact_proven",
        "erase_proven",
        "persistent_media_mutation_proven",
        "authorizes_device_contact",
        "authorizes_erase",
        "authorizes_mutation",
        "device_contact",
    ):
        assert name not in parameters

    expected = _expected()
    observation = parse_nano3_fixture_first_usb_observation(_signed(expected)[0])
    with pytest.raises(TypeError):
        Nano3FixtureFirstUsbObservationFacts(
            observation=observation,
            observation_sha256=_hash("a"),
            fixture_public_key_sha256=_hash("b"),
            verification_time_utc=1,
            authorizes_erase=True,  # type: ignore[call-arg]
        )


def test_fingerprint_digest_exactly_matches_existing_public_projection() -> None:
    projection = _fingerprint()
    observed = tuple(
        (window.name, window.offset, window.size, window.sha256) for window in projection.windows
    )
    info = K230DeviceInfo(
        capacity=projection.capacity,
        block_size=projection.block_size,
        erase_size=projection.erase_size,
        timeout_ms=0,
        write_protect=0,
        media_type=projection.media_type,
        valid=True,
    )
    profile = K230_FINGERPRINT_PROFILES["nano3"]
    profile = replace(profile, profile_revision=projection.profile_revision)

    assert canonical_k230_fingerprint_projection_bytes(projection).endswith(b"}")
    assert not canonical_k230_fingerprint_projection_bytes(projection).endswith(b"\n")
    assert compute_k230_fingerprint_projection_sha256(projection) == _fingerprint_digest(
        profile, info, observed
    )


def test_fixture_label_correlation_digest_is_domain_separated_and_exact() -> None:
    expected = _expected()
    canonical = canonical_nano3_fixture_label_correlation_bytes(expected.fixture, expected.target)

    assert canonical.startswith(
        b'{"fixture":{"controller_id":"controller-01","fixture_id":"fixture-nano3-01"'
    )
    assert NANO3_FIXTURE_FIRST_USB_LABEL_CORRELATION_SCHEMA.encode() in canonical
    assert b"fixture_firmware_sha256" not in canonical
    assert hashlib.sha256(canonical).hexdigest() == expected.target.device_identity_digest
    changed_fixture = replace(expected.fixture, controller_id="controller-02")
    assert (
        compute_nano3_fixture_label_correlation_sha256(changed_fixture, expected.target)
        != expected.target.device_identity_digest
    )


def test_fixture_label_correlation_digest_tamper_is_rejected() -> None:
    record = _record(_expected())
    record["target"]["device_identity_digest"] = _hash("9")
    _assert_parse_rejected(record, "label correlation digest")

    record = _record(_expected())
    record["target"]["operator_asset_id"] = "operator-unit-0002"
    _assert_parse_rejected(record, "label correlation digest")


@pytest.mark.parametrize(
    "mutation,match",
    [
        (
            lambda record: (
                record["fingerprint"].__setitem__("profile_revision", "nano3-r9-fake"),
                record["target"].__setitem__("profile_revision", "nano3-r9-fake"),
            ),
            "profile revision",
        ),
        (
            lambda record: record["fingerprint"]["geometry"].__setitem__(
                "capacity", 64 * 1024 * 1024
            ),
            "capacity",
        ),
        (
            lambda record: record["fingerprint"]["geometry"].__setitem__("block_size", 4096),
            "block size",
        ),
        (
            lambda record: record["fingerprint"]["windows"][2].__setitem__("offset", 0x00101000),
            "windows",
        ),
        (
            lambda record: record["fingerprint"]["windows"][0].__setitem__("sha256", _hash("9")),
            "window hashes",
        ),
        (
            lambda record: record["fingerprint"].__setitem__(
                "accepted_revision", "fake-but-self-consistent-revision"
            ),
            "accepted revision",
        ),
    ],
)
def test_self_consistent_fake_fingerprint_cannot_escape_pinned_profile(
    mutation, match: str
) -> None:
    record = _record(_expected())
    mutation(record)
    _refresh_fingerprint_digest(record)
    _refresh_fixture_label_correlation_digest(record)
    _assert_parse_rejected(record, match)


@pytest.mark.parametrize(
    "section,field,replacement",
    [
        ("session", "host_challenge", _hash("9")),
        ("fixture", "controller_id", "controller-02"),
        ("target", "hardware_revision", "nano3-hw-r2"),
        ("usb", "bus", 4),
        ("bindings", "manifest_sha256", _hash("8")),
        ("counter", "counter_domain", "fixture-nano3-first-usb-v2"),
        ("timing", "observed_at_utc", 1_800_000_003),
    ],
)
def test_every_major_binding_is_compared_to_independent_expectations(
    section: str, field: str, replacement: object
) -> None:
    expected = _expected()
    record_bytes, signature, public_key = _signed(expected)
    nested = getattr(expected, section)
    wrong_expected = replace(expected, **{section: replace(nested, **{field: replacement})})

    with pytest.raises(Nano3FixtureFirstUsbError):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=wrong_expected,
            verification_time_utc=1_800_000_004,
        )


def test_fingerprint_accepted_revision_is_independently_bound() -> None:
    expected = _expected()
    record_bytes, signature, public_key = _signed(expected)
    wrong = replace(
        expected,
        fingerprint=replace(
            expected.fingerprint,
            accepted_revision="nano3-stock-2.0.7-held-donor",
        ),
    )
    with pytest.raises(Nano3FixtureFirstUsbError):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=wrong,
            verification_time_utc=1_800_000_004,
        )


def test_wrong_signature_public_key_and_derived_key_id_fail() -> None:
    expected = _expected()
    record_bytes, signature, public_key = _signed(expected)
    invalid_signature = bytearray(signature)
    invalid_signature[0] ^= 1
    kwargs = {
        "record_bytes": record_bytes,
        "fixture_public_key": public_key,
        "expected_bindings": expected,
        "verification_time_utc": 1_800_000_004,
    }
    with pytest.raises(
        Nano3FixtureFirstUsbError,
        match="signature is invalid|detached signature.R",
    ):
        verify_nano3_fixture_first_usb_observation(signature=bytes(invalid_signature), **kwargs)

    other_key = Ed25519PrivateKey.from_private_bytes(bytes(range(33, 65)))
    other_public = other_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    with pytest.raises(Nano3FixtureFirstUsbError, match="expected key ID"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature,
            fixture_public_key=other_public,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )

    wrong_fixture = replace(expected.fixture, fixture_key_id="ed25519-sha256:" + _hash("8"))
    with pytest.raises(Nano3FixtureFirstUsbError, match="expected key ID"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=replace(expected, fixture=wrong_fixture),
            verification_time_utc=1_800_000_004,
        )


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
def test_small_order_and_noncanonical_fixture_public_keys_fail_before_digest_or_crypto(
    invalid_public_key: bytes,
) -> None:
    expected = _expected_for_public_key(invalid_public_key)
    record_bytes = canonical_nano3_fixture_first_usb_observation_bytes(_record(expected))
    with pytest.raises(
        Nano3FixtureFirstUsbError,
        match="small-order|non-canonical|curve point|prime-order",
    ):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=b"\x00" * 64,
            fixture_public_key=invalid_public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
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
def test_first_usb_signature_r_requires_strict_prime_subgroup(invalid_r: bytes) -> None:
    expected = _expected()
    record_bytes, _, public_key = _signed(expected)
    with pytest.raises(
        Nano3FixtureFirstUsbError,
        match="small-order|non-canonical|curve point|prime-order",
    ):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=invalid_r + b"\x00" * 32,
            fixture_public_key=public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )


def test_first_usb_signature_s_plus_subgroup_order_is_rejected() -> None:
    expected = _expected()
    record_bytes, signature, public_key = _signed(expected)
    noncanonical_s = int.from_bytes(signature[32:], "little") + ED25519_SUBGROUP_ORDER
    with pytest.raises(Nano3FixtureFirstUsbError, match="canonical.*scalar"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature[:32] + noncanonical_s.to_bytes(32, "little"),
            fixture_public_key=public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )


def test_provider_accepted_identity_r_signature_is_rejected_by_strict_profile() -> None:
    expected = _expected()
    record_bytes = canonical_nano3_fixture_first_usb_observation_bytes(_record(expected))
    seed = bytes(range(1, 33))
    expanded = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(expanded[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 63
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    _, public_key, _ = _fixture_key()
    identity_r = b"\x01" + b"\x00" * 31
    challenge = (
        int.from_bytes(
            hashlib.sha512(identity_r + public_key + record_bytes).digest(),
            "little",
        )
        % ED25519_SUBGROUP_ORDER
    )
    provider_accepted = identity_r + (challenge * scalar % ED25519_SUBGROUP_ORDER).to_bytes(
        32, "little"
    )
    Ed25519PublicKey.from_public_bytes(public_key).verify(provider_accepted, record_bytes)

    with pytest.raises(Nano3FixtureFirstUsbError, match="small-order"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=provider_accepted,
            fixture_public_key=public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )


def test_provider_accepted_mixed_order_key_is_rejected_by_strict_profile() -> None:
    mixed_public_key = bytes.fromhex(
        "747f98573fd1bbea07d24eef0bd70b64a031e6bbe7c43e157044e9dec2ac7352"
    )
    provider_accepted = bytes.fromhex(
        "24b32774634caeb3b3ed6d099283655e5ea10ddd820b53fedba4ac40175b77bfb"
        "4b43cad620cac9a91b329e839cca931bfa168c2a40a348308761bafb7fb1408"
    )
    expected = _expected_for_public_key(mixed_public_key)
    record_bytes = canonical_nano3_fixture_first_usb_observation_bytes(_record(expected))
    assert hashlib.sha256(record_bytes).hexdigest() == (
        "56219ba946bd6d0374260932410604ea1bac518df7dc43cc1785d9e3e2c35b71"
    )
    Ed25519PublicKey.from_public_bytes(mixed_public_key).verify(
        provider_accepted,
        record_bytes,
    )

    with pytest.raises(Nano3FixtureFirstUsbError, match="prime-order"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=provider_accepted,
            fixture_public_key=mixed_public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )


def test_backend_universal_small_order_forgery_is_rejected_end_to_end() -> None:
    forged_public_key = b"\x01" + b"\x00" * 31
    expected = _expected_for_public_key(forged_public_key)
    record_bytes = canonical_nano3_fixture_first_usb_observation_bytes(_record(expected))
    universal_forgery = forged_public_key + b"\x00" * 32

    with pytest.raises(Nano3FixtureFirstUsbError, match="small-order"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=universal_forgery,
            fixture_public_key=forged_public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("algorithm", "rsa-pss"),
        ("detached", False),
        ("role", "deployment-authority"),
        ("purpose", "authorize-first-erase"),
    ],
)
def test_signer_role_and_purpose_misuse_is_rejected(field: str, value: object) -> None:
    record = _record(_expected())
    record["signer"][field] = value
    _assert_parse_rejected(record, "signer")


@pytest.mark.parametrize(
    "mutator",
    [
        lambda record: record["fingerprint"].__setitem__("verdict", "rejected"),
        lambda record: record["fingerprint"].__setitem__("accepted_revision", "pending"),
        lambda record: record["fingerprint"]["geometry"].__setitem__("media_type", 1),
        lambda record: record["fingerprint"].__setitem__("bytes_read", 4096),
        lambda record: record["fingerprint"]["windows"][1].__setitem__("name", "spl_a"),
        lambda record: record["fingerprint"]["windows"][1].__setitem__("offset", 2048),
        lambda record: record["fingerprint"]["windows"][1].__setitem__("offset", 128 * 1024 * 1024),
    ],
)
def test_invalid_fingerprint_facts_fail_even_with_self_consistent_digest(mutator) -> None:
    record = _record(_expected())
    mutator(record)
    _refresh_fingerprint_digest(record)
    _assert_parse_rejected(record, "fingerprint")


def test_claimed_fingerprint_digest_cannot_self_certify() -> None:
    record = _record(_expected())
    record["fingerprint"]["windows"][0]["sha256"] = _hash("9")
    _assert_parse_rejected(record, "fingerprint digest")


@pytest.mark.parametrize(
    "mutation,match",
    [
        (lambda record: record["usb"].__setitem__("vid", 0xFFFF), "VID/PID"),
        (lambda record: record["usb"].__setitem__("pid", 0xFFFF), "VID/PID"),
        (lambda record: record["usb"].__setitem__("bus", 0), "usb.bus"),
        (lambda record: record["usb"].__setitem__("port_numbers", []), "port_numbers"),
        (lambda record: record["usb"].__setitem__("port_numbers", [2, 0]), "port_numbers"),
        (lambda record: record["usb"].__setitem__("loader_sha256", _hash("9")), "loader"),
    ],
)
def test_usb_topology_and_loader_are_closed(mutation, match: str) -> None:
    record = _record(_expected())
    mutation(record)
    _assert_parse_rejected(record, match)


@pytest.mark.parametrize(
    "predecessor,observation",
    [(40, 40), (40, 42), (41, 40), (-1, 0)],
)
def test_counter_must_be_exactly_predecessor_plus_one(predecessor: int, observation: int) -> None:
    record = _record(_expected())
    record["counter"]["predecessor_counter"] = predecessor
    record["counter"]["observation_counter"] = observation
    _assert_parse_rejected(record, "counter")


@pytest.mark.parametrize(
    "issued,observed,expires",
    [
        (1_800_000_003, 1_800_000_002, 1_800_000_029),
        (1_800_000_000, 1_800_000_030, 1_800_000_030),
        (1_800_000_000, 1_800_000_002, 1_800_000_031),
    ],
)
def test_record_chronology_and_ttl_fail_closed(issued: int, observed: int, expires: int) -> None:
    record = _record(_expected())
    record["timing"] = {
        "issued_at_utc": issued,
        "observed_at_utc": observed,
        "expires_at_utc": expires,
    }
    _assert_parse_rejected(record, "timing|TTL")


@pytest.mark.parametrize(
    "timing,verification_time,match",
    [
        (Nano3FirstUsbTiming(100, 102, 130), 96, "future-clock skew"),
        (Nano3FirstUsbTiming(100, 105, 130), 99, "future-clock skew"),
        (Nano3FirstUsbTiming(100, 102, 130), 130, "expired"),
        (Nano3FirstUsbTiming(100, 102, 132), 132, "TTL"),
        (Nano3FirstUsbTiming(100, 102, 130), 132, "expired"),
    ],
)
def test_live_time_bounds_are_strict(
    timing: Nano3FirstUsbTiming, verification_time: int, match: str
) -> None:
    expected = replace(_expected(), timing=timing)
    record_bytes, signature, public_key = _signed(expected)
    with pytest.raises(Nano3FixtureFirstUsbError, match=match):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=expected,
            verification_time_utc=verification_time,
        )


def test_live_age_exactly_thirty_seconds_is_rejected_before_expiry() -> None:
    timing = Nano3FirstUsbTiming(100, 101, 130)
    expected = replace(_expected(), timing=timing)
    record_bytes, signature, public_key = _signed(expected)
    with pytest.raises(Nano3FixtureFirstUsbError, match="expired|live-age"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=expected,
            verification_time_utc=131,
        )


def test_unknown_duplicate_noninteger_noncanonical_and_nonascii_fail() -> None:
    record = _record(_expected())
    record["unknown"] = "closed"
    _assert_parse_rejected(record, "unknown")

    duplicate = (
        b'{"schema":"dcent.nano3.fixture-first-usb-observation.v1",'
        b'"schema":"dcent.nano3.fixture-first-usb-observation.v1"}\n'
    )
    with pytest.raises(Nano3FixtureFirstUsbError, match="repeats JSON key"):
        parse_nano3_fixture_first_usb_observation(duplicate)

    record = _record(_expected())
    record["usb"]["bus"] = 3.0
    _assert_parse_rejected(record, "non-integer")

    pretty = (json.dumps(_record(_expected()), indent=2) + "\n").encode("ascii")
    with pytest.raises(Nano3FixtureFirstUsbError, match="not canonical"):
        parse_nano3_fixture_first_usb_observation(pretty)

    nonascii = canonical_nano3_fixture_first_usb_observation_bytes(_record(_expected())).replace(
        b"Canaan", "Canáan".encode()
    )
    with pytest.raises(Nano3FixtureFirstUsbError, match="cannot parse"):
        parse_nano3_fixture_first_usb_observation(nonascii)


def test_nan_excess_depth_and_oversize_fail_closed() -> None:
    with pytest.raises(Nano3FixtureFirstUsbError, match="non-integer"):
        parse_nano3_fixture_first_usb_observation(b'{"value":NaN}\n')

    nested = b"[" * 1_100 + b"0" + b"]" * 1_100
    with pytest.raises(Nano3FixtureFirstUsbError, match="nesting|must be an object"):
        parse_nano3_fixture_first_usb_observation(nested)

    with pytest.raises(Nano3FixtureFirstUsbError, match="size"):
        parse_nano3_fixture_first_usb_observation(
            b" " * (MAX_NANO3_FIXTURE_FIRST_USB_RECORD_BYTES + 1)
        )


def test_session_challenge_nonce_and_identity_must_be_exact_nonplaceholder_values() -> None:
    cases = [
        ("session", "session_id", "00000000-0000-0000-0000-000000000000"),
        ("session", "host_challenge", "0" * 64),
        ("bindings", "operation_nonce", "0" * 64),
        ("target", "operator_asset_id", "pending-unit"),
        ("target", "identity_assurance", "cryptographic-unit-claim"),
    ]
    for section, field, value in cases:
        record = copy.deepcopy(_record(_expected()))
        record[section][field] = value
        _assert_parse_rejected(record)


def test_verifier_rejects_untyped_expectations_and_nonbyte_crypto_inputs() -> None:
    expected = _expected()
    record_bytes, signature, public_key = _signed(expected)
    with pytest.raises(Nano3FixtureFirstUsbError, match="typed independent"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=object(),  # type: ignore[arg-type]
            verification_time_utc=1_800_000_004,
        )
    with pytest.raises(Nano3FixtureFirstUsbError, match="64 raw bytes"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature.hex(),  # type: ignore[arg-type]
            fixture_public_key=public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )
    with pytest.raises(Nano3FixtureFirstUsbError, match="32 raw bytes"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature,
            fixture_public_key=public_key.hex(),  # type: ignore[arg-type]
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )


def test_malformed_record_is_rejected_before_ed25519_work(monkeypatch) -> None:
    expected = _expected()
    _, signature, public_key = _signed(expected)

    class CryptoMustNotRun:
        @staticmethod
        def from_public_bytes(_public_key):
            raise AssertionError("Ed25519 verification ran before record parsing")

    def key_admission_must_not_run(*_args: object) -> None:
        raise AssertionError("Ed25519 key admission ran before record parsing")

    monkeypatch.setattr(first_usb, "Ed25519PublicKey", CryptoMustNotRun)
    monkeypatch.setattr(
        first_usb,
        "_validate_ed25519_public_encoding",
        key_admission_must_not_run,
    )
    with pytest.raises(Nano3FixtureFirstUsbError, match="supplied as bytes"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes="not-bytes",  # type: ignore[arg-type]
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )
    with pytest.raises(Nano3FixtureFirstUsbError, match="size"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=b"x" * (MAX_NANO3_FIXTURE_FIRST_USB_RECORD_BYTES + 1),
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )
    with pytest.raises(Nano3FixtureFirstUsbError, match="cannot parse"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=b"not-json\n",
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=expected,
            verification_time_utc=1_800_000_004,
        )


def test_valid_signed_record_is_parsed_only_once(monkeypatch) -> None:
    expected = _expected()
    record_bytes, signature, public_key = _signed(expected)
    original_parser = first_usb.parse_nano3_fixture_first_usb_observation
    calls = []

    def recording_parser(value):
        calls.append(value)
        return original_parser(value)

    monkeypatch.setattr(first_usb, "parse_nano3_fixture_first_usb_observation", recording_parser)
    verify_nano3_fixture_first_usb_observation(
        record_bytes=record_bytes,
        signature=signature,
        fixture_public_key=public_key,
        expected_bindings=expected,
        verification_time_utc=1_800_000_004,
    )
    assert sum(value is record_bytes for value in calls) == 1


def test_malformed_nested_expected_binding_has_controlled_domain_error() -> None:
    expected = _expected()
    record_bytes, signature, public_key = _signed(expected)
    malformed = replace(expected, session=object())  # type: ignore[arg-type]
    with pytest.raises(Nano3FixtureFirstUsbError, match="expected_bindings.session"):
        verify_nano3_fixture_first_usb_observation(
            record_bytes=record_bytes,
            signature=signature,
            fixture_public_key=public_key,
            expected_bindings=malformed,
            verification_time_utc=1_800_000_004,
        )


def test_observation_schema_has_no_device_address_or_authority_fields() -> None:
    record = _record(_expected())
    serialized = canonical_nano3_fixture_first_usb_observation_bytes(record)
    assert b'"address"' not in serialized
    assert b'"authorizes_erase"' not in serialized
    assert b'"authorizes_device_contact"' not in serialized

    record["usb"]["address"] = 7
    _assert_parse_rejected(record, "unknown")
