# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from dataclasses import fields, replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_live_usb_custody as custody


_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
_PUBLIC_KEY = _PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("ascii")).hexdigest()


def _key_id(public_key: bytes = _PUBLIC_KEY) -> str:
    return "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()


def _expected() -> custody.Nano3FixtureLiveUsbCustodyExpectedBindings:
    trust = custody.Nano3LiveUsbCustodyTrust(
        profile_id="nano3-fixture-erase-trust-v2",
        revision="r1",
        profile_sha256=_sha("trust-profile"),
    )
    fixture = custody.Nano3LiveUsbCustodyFixture(
        fixture_id="nano3-fixture-01",
        station_id="nano3-station-01",
        controller_id="nano3-usb-proxy-01",
        controller_firmware_sha256=_sha("controller-firmware"),
        fixture_key_id=_key_id(),
    )
    session = custody.Nano3LiveUsbCustodySession(
        session_id="22222222-2222-4222-8222-222222222222",
        campaign_id="33333333-3333-4333-8333-333333333333",
        host_challenge=_sha("host-challenge"),
        operation_nonce=_sha("operation-nonce"),
    )
    usb = custody.Nano3LiveUsbCustodyTopology(
        topology=custody.NANO3_FIXTURE_LIVE_USB_CUSTODY_TOPOLOGY,
        vid=custody.NANO3_FIXTURE_LIVE_USB_CUSTODY_VID,
        pid=custody.NANO3_FIXTURE_LIVE_USB_CUSTODY_PID,
        bus=4,
        port_numbers=(3, 1),
        physical_path_sha256=_sha("physical-path"),
        loader_sha256=_sha("reviewed-loader"),
        bootrom_observed_before_loader=True,
        loader_uploaded_by_fixture=True,
        host_direct_usb_path_blocked=True,
        fixture_proxy_exclusive=True,
        downstream_reenumeration_continuous=True,
    )
    bindings = custody.Nano3LiveUsbCustodyBindings(
        plan_profile=custody.NANO3_FIXTURE_LIVE_USB_CUSTODY_PLAN,
        write_set_sha256=_sha("write-set"),
        candidate_image_sha256=_sha("candidate-image"),
        rollback_image_sha256=_sha("rollback-image"),
        recovery_set_binding_sha256=_sha("recovery-set"),
        release_manifest_sha256=_sha("release-manifest"),
        deployment_permit_sha256=_sha("deployment-permit"),
        global_consumption_receipt_sha256=_sha("global-consumption"),
        first_usb_observation_sha256=_sha("first-usb"),
        live_fingerprint_sha256=_sha("live-fingerprint"),
        fresh_safety_acquisition_sha256=_sha("fresh-safety"),
    )
    counter = custody.Nano3LiveUsbCustodyCounter(
        counter_domain="nano3-fixture-01-usb-custody",
        predecessor_counter=41,
        custody_counter=42,
        durable_log_committed=True,
    )
    timing = custody.Nano3LiveUsbCustodyTiming(
        issued_at_utc=100,
        observed_at_utc=101,
        expires_at_utc=105,
    )
    latch = custody.Nano3LiveUsbCustodyLatch(
        state=custody.NANO3_FIXTURE_LIVE_USB_CUSTODY_LATCH_STATE,
        latch_token_sha256=custody.compute_nano3_fixture_live_usb_latch_token_sha256(
            trust=trust,
            fixture=fixture,
            session=session,
            usb=usb,
            bindings=bindings,
            counter=counter,
            timing=timing,
        ),
        mutation_latch_armed=True,
        first_erase_observed=False,
    )
    return custody.Nano3FixtureLiveUsbCustodyExpectedBindings(
        receipt_id="11111111-1111-4111-8111-111111111111",
        trust=trust,
        fixture=fixture,
        session=session,
        usb=usb,
        bindings=bindings,
        counter=counter,
        latch=latch,
        timing=timing,
    )


def _raw(expected: custody.Nano3FixtureLiveUsbCustodyExpectedBindings | None = None) -> bytes:
    return custody.build_nano3_fixture_live_usb_custody(
        expected_bindings=_expected() if expected is None else expected
    )


def _verify(
    *,
    expected: custody.Nano3FixtureLiveUsbCustodyExpectedBindings | None = None,
    raw: bytes | None = None,
    signature: bytes | None = None,
    public_key: bytes = _PUBLIC_KEY,
    now: int = 102,
) -> custody.Nano3FixtureLiveUsbCustodyVerification:
    selected = _expected() if expected is None else expected
    record = _raw(selected) if raw is None else raw
    detached = _PRIVATE_KEY.sign(record) if signature is None else signature
    return custody.verify_nano3_fixture_live_usb_custody(
        record_bytes=record,
        signature=detached,
        fixture_public_key=public_key,
        expected_bindings=selected,
        verification_time_utc=now,
    )


def _mapping(raw: bytes | None = None) -> dict[str, object]:
    return json.loads((_raw() if raw is None else raw).decode("ascii"))


def _encode(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def test_valid_receipt_round_trips_and_never_grants_authority() -> None:
    result = _verify()
    assert result.receipt.schema == custody.NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA
    assert result.receipt.counter.custody_counter == 42
    assert result.signature_verified is True
    assert result.exact_expected_bindings_verified is True
    assert result.durable_counter_transition_attested is True
    assert result.exclusive_usb_custody_attested is True
    assert result.one_shot_latch_armed_attested is True
    assert result.physical_usb_custody_proven is False
    assert result.counter_persistence_proven is False
    assert result.trusted_time_proven is False
    assert result.authorizes_device_contact is False
    assert result.authorizes_erase is False
    assert result.authorizes_mutation is False
    assert result.authorizes_native_tx is False
    assert result.authorizes_energization is False
    assert result.device_contact == "none"
    assert result.verification_scope == custody.NANO3_FIXTURE_LIVE_USB_CUSTODY_SCOPE


def test_builder_is_exact_and_deterministic() -> None:
    first = _raw()
    second = _raw()
    assert first == second
    assert first.endswith(b"\n")
    assert custody.parse_nano3_fixture_live_usb_custody(first).receipt_id == (
        _expected().receipt_id
    )


def test_signature_and_key_identity_are_cryptographically_bound() -> None:
    raw = _raw()
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="signature"):
        _verify(raw=raw, signature=b"\x01" * 64)

    wrong_private = Ed25519PrivateKey.from_private_bytes(bytes(range(33, 65)))
    wrong_public = wrong_private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="key ID"):
        _verify(raw=raw, public_key=wrong_public, signature=wrong_private.sign(raw))


def test_complete_independent_expectations_cannot_drift() -> None:
    raw = _raw()
    original = _expected()
    bindings = replace(original.bindings, write_set_sha256=_sha("other-write-set"))
    latch = replace(
        original.latch,
        latch_token_sha256=custody.compute_nano3_fixture_live_usb_latch_token_sha256(
            trust=original.trust,
            fixture=original.fixture,
            session=original.session,
            usb=original.usb,
            bindings=bindings,
            counter=original.counter,
            timing=original.timing,
        ),
    )
    changed = replace(original, bindings=bindings, latch=latch)
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="expected bindings"):
        _verify(expected=changed, raw=raw, signature=_PRIVATE_KEY.sign(raw))


@pytest.mark.parametrize(
    ("section", "field", "value", "message"),
    (
        ("usb", "topology", "wrong-topology", "topology"),
        ("usb", "vid", 1, "VID/PID"),
        ("usb", "pid", 1, "VID/PID"),
        ("usb", "bootrom_observed_before_loader", False, "exactly true"),
        ("usb", "loader_uploaded_by_fixture", False, "exactly true"),
        ("usb", "host_direct_usb_path_blocked", False, "exactly true"),
        ("usb", "fixture_proxy_exclusive", False, "exactly true"),
        ("usb", "downstream_reenumeration_continuous", False, "exactly true"),
        ("bindings", "plan_profile", "wrong-plan", "recovery-B"),
        ("counter", "custody_counter", 43, "exactly one"),
        ("counter", "durable_log_committed", False, "exactly true"),
        ("latch", "state", "wrong-state", "one-shot"),
        ("latch", "mutation_latch_armed", False, "exactly true"),
        ("latch", "first_erase_observed", True, "exactly false"),
    ),
)
def test_custody_claims_are_exact(
    section: str, field: str, value: object, message: str
) -> None:
    record = _mapping()
    nested = record[section]
    assert isinstance(nested, dict)
    nested[field] = value
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match=message):
        custody.parse_nano3_fixture_live_usb_custody(_encode(record))


def test_digest_roles_must_be_nonzero_distinct_and_exact() -> None:
    record = _mapping()
    bindings = record["bindings"]
    assert isinstance(bindings, dict)
    bindings["write_set_sha256"] = bindings["candidate_image_sha256"]
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="must not alias"):
        custody.parse_nano3_fixture_live_usb_custody(_encode(record))

    bindings["write_set_sha256"] = "0" * 64
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="nonzero"):
        custody.parse_nano3_fixture_live_usb_custody(_encode(record))


@pytest.mark.parametrize(
    ("issued", "observed", "expires"),
    ((100, 99, 105), (100, 100, 100), (100, 101, 106)),
)
def test_timing_order_and_ttl_are_strict(issued: int, observed: int, expires: int) -> None:
    record = _mapping()
    record["timing"] = {
        "issued_at_utc": issued,
        "observed_at_utc": observed,
        "expires_at_utc": expires,
    }
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="five-second"):
        custody.parse_nano3_fixture_live_usb_custody(_encode(record))


@pytest.mark.parametrize("now", (100, 103, 105))
def test_live_verification_requires_observed_nonexpired_sub_two_second_age(now: int) -> None:
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="two-second"):
        _verify(now=now)


def test_unknown_duplicate_noncanonical_float_and_unicode_fail_before_crypto() -> None:
    record = _mapping()
    record["unknown"] = True
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="keys mismatch"):
        custody.parse_nano3_fixture_live_usb_custody(_encode(record))

    raw = _raw()
    duplicate = raw.replace(
        b'{"bindings":',
        b'{"schema":"dcent.nano3.fixture-live-usb-custody.v1","bindings":',
        1,
    )
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="repeats JSON key"):
        custody.parse_nano3_fixture_live_usb_custody(duplicate)

    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="canonical"):
        custody.parse_nano3_fixture_live_usb_custody(raw[:-1])

    float_raw = raw.replace(b'"bus":4', b'"bus":4.0')
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="non-integer"):
        custody.parse_nano3_fixture_live_usb_custody(float_raw)

    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="parse"):
        custody.parse_nano3_fixture_live_usb_custody(raw.replace(b"nano3", "nanó3".encode()))


def test_schema_placeholder_uuid_and_port_path_fail_closed() -> None:
    record = _mapping()
    record["schema"] = "dcent.nano3.fixture-live-usb-custody.v2"
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="unsupported"):
        custody.parse_nano3_fixture_live_usb_custody(_encode(record))

    record = _mapping()
    record["receipt_id"] = "00000000-0000-0000-0000-000000000000"
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="nonzero"):
        custody.parse_nano3_fixture_live_usb_custody(_encode(record))

    record = _mapping()
    fixture = record["fixture"]
    assert isinstance(fixture, dict)
    fixture["fixture_id"] = "fixture-placeholder"
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="non-placeholder"):
        custody.parse_nano3_fixture_live_usb_custody(_encode(record))

    record = _mapping()
    usb = record["usb"]
    assert isinstance(usb, dict)
    usb["port_numbers"] = []
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="integer path"):
        custody.parse_nano3_fixture_live_usb_custody(_encode(record))


def test_oversize_mutable_public_key_and_noncanonical_signature_fail() -> None:
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="bounded immutable"):
        custody.parse_nano3_fixture_live_usb_custody(
            b"{" + b" " * custody.NANO3_FIXTURE_LIVE_USB_CUSTODY_MAX_RECORD_BYTES + b"}"
        )
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="immutable"):
        custody.parse_nano3_fixture_live_usb_custody(bytearray(_raw()))  # type: ignore[arg-type]
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="32 immutable"):
        _verify(public_key=bytearray(_PUBLIC_KEY))  # type: ignore[arg-type]

    invalid_scalar = b"\x01" * 32 + custody._ED25519_SUBGROUP_ORDER.to_bytes(32, "little")
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="scalar"):
        _verify(signature=invalid_scalar)


def test_small_order_public_key_and_result_fields_are_non_constructible_authority() -> None:
    with pytest.raises(custody.Nano3FixtureLiveUsbCustodyError, match="small-order"):
        _verify(public_key=b"\x01" + b"\x00" * 31)

    result_fields = {item.name for item in fields(custody.Nano3FixtureLiveUsbCustodyVerification)}
    assert {
        "authorizes_device_contact",
        "authorizes_erase",
        "authorizes_mutation",
        "authorizes_native_tx",
        "authorizes_energization",
    } <= result_fields
    result = _verify()
    with pytest.raises(TypeError):
        custody.Nano3FixtureLiveUsbCustodyVerification(
            receipt=result.receipt,
            receipt_sha256=result.receipt_sha256,
            fixture_public_key_sha256=result.fixture_public_key_sha256,
            verification_time_utc=result.verification_time_utc,
            authorizes_erase=True,
        )
