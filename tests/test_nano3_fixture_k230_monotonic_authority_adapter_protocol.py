# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import sys

import base64
import hashlib
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_adapter_protocol as adapter
from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA,
    Nano3FixtureK230MonotonicAuthorityProfile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_hardware import (
    Nano3FixtureK230MonotonicAuthorityHardware,
)


_GENERATION = "00000000-0000-4000-8000-000000000901"
_REQUEST_IDS = tuple(f"00000000-0000-4000-8000-{value:012d}" for value in range(1, 32))
_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_package_case = _PACKAGE_TEST["_case"]


def _canonical(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _raw_public(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def _profile(private: Ed25519PrivateKey):
    public = _raw_public(private)
    controller = _raw_public(Ed25519PrivateKey.from_private_bytes(b"c" * 32))
    authority = Nano3FixtureK230MonotonicAuthorityProfile(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA,
        authority_id="authority-1",
        endpoint_url="https://counter.fixture.example:9443/v1/nano3/acquisition-checkpoints",
        authority_key_id="ed25519-sha256:" + hashlib.sha256(public).hexdigest(),
        authority_public_key=public,
        controller_key_id="ed25519-sha256:" + hashlib.sha256(controller).hexdigest(),
        controller_public_key=controller,
        tls_server_spki_sha256="a" * 64,
        controller_tls_client_spki_sha256="b" * 64,
    )
    return adapter.Nano3FixtureK230MonotonicAuthorityAdapterProfile(
        authority_profile=authority,
        journal_generation_id=_GENERATION,
        counter_resource_id="tpm2-nv:0x01800100",
        signer_resource_id="hsm:ed25519:nano3-authority-1",
    )


def _runtime(*, wrong_response_signer: bool = False):
    private = Ed25519PrivateKey.from_private_bytes(b"a" * 32)
    profile = _profile(private)
    state = {"counter": 0, "advances": [], "requests": []}

    def read(generation: str) -> int:
        assert generation == _GENERATION
        return state["counter"]

    def advance(generation: str, expected: int, request_sha256: str) -> int:
        assert generation == _GENERATION
        assert state["counter"] == expected
        state["advances"].append((expected, request_sha256))
        state["counter"] += 1
        return state["counter"]

    response_private = (
        Ed25519PrivateKey.from_private_bytes(b"z" * 32) if wrong_response_signer else private
    )

    def exchange(request_bytes: bytes) -> bytes:
        state["requests"].append(request_bytes)
        return adapter.handle_nano3_fixture_k230_monotonic_authority_adapter_request(
            request_bytes=request_bytes,
            profile=profile,
            counter_reader=read,
            counter_advancer=advance,
            signer=response_private.sign,
            clock=lambda: 100,
        )

    ids = iter(_REQUEST_IDS)
    client = adapter.Nano3FixtureK230MonotonicAuthorityAdapterClient(
        profile=profile,
        exchange=exchange,
        clock=lambda: 100,
        request_id=lambda: next(ids),
    )
    return private, profile, state, client, exchange, read, advance


def _resign_envelope(
    envelope_bytes: bytes,
    private: Ed25519PrivateKey,
    mutate,
) -> bytes:
    envelope = json.loads(envelope_bytes)
    record = json.loads(base64.b64decode(envelope["record_base64"]))
    mutate(record)
    record_bytes = _canonical(record)
    return _canonical(
        {
            "schema": envelope["schema"],
            "record_base64": base64.b64encode(record_bytes).decode("ascii"),
            "signature_base64": base64.b64encode(private.sign(record_bytes)).decode("ascii"),
        }
    )


def test_live_current_advance_and_sign_roundtrip() -> None:
    private, profile, state, client, _exchange, _read, _advance = _runtime()
    digest = hashlib.sha256(b"controller-transition").hexdigest()

    assert client.current() == 0
    assert client.advance(expected_counter=0, request_sha256=digest) == 1
    signature = client.sign(b"checkpoint")
    private.public_key().verify(signature, b"checkpoint")

    assert state["counter"] == 1
    assert state["advances"] == [(0, digest)]
    assert len(state["requests"]) == 3
    parsed = adapter.parse_nano3_fixture_k230_monotonic_authority_adapter_request(
        record_bytes=state["requests"][2],
        profile=profile,
        verification_time_utc=100,
    )
    assert parsed.operation == "sign"
    assert parsed.payload == b"checkpoint"
    assert parsed.authorizes_device_contact is False
    assert parsed.authorizes_mutation is False


def test_signing_payload_is_bounded_to_the_yubihsm_message_buffer() -> None:
    private = Ed25519PrivateKey.from_private_bytes(b"a" * 32)
    profile = _profile(private)
    limit = adapter.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_SIGNING_PAYLOAD_BYTES
    accepted = adapter.build_nano3_fixture_k230_monotonic_authority_adapter_request(
        profile=profile,
        operation="sign",
        issued_at_utc=100,
        request_id=_REQUEST_IDS[0],
        payload=b"x" * limit,
    )
    assert accepted.payload == b"x" * limit
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="oversized",
    ):
        adapter.build_nano3_fixture_k230_monotonic_authority_adapter_request(
            profile=profile,
            operation="sign",
            issued_at_utc=100,
            request_id=_REQUEST_IDS[1],
            payload=b"x" * (limit + 1),
        )


def test_remote_client_backs_existing_strict_hardware_interface() -> None:
    private, _profile_value, state, client, _exchange, _read, _advance = _runtime()
    hardware = adapter.build_nano3_fixture_k230_monotonic_authority_remote_hardware(client)
    digest = hashlib.sha256(b"transition").hexdigest()

    assert type(hardware) is Nano3FixtureK230MonotonicAuthorityHardware
    assert hardware.current() == 0
    assert hardware.advance(expected_counter=0, request_sha256=digest) == 1
    signature = hardware.sign(b"authority-response")
    private.public_key().verify(signature, b"authority-response")
    assert state["counter"] == 1


def test_response_is_signed_before_semantic_acceptance_and_request_bound() -> None:
    private, profile, _state, _client, exchange, _read, _advance = _runtime()
    request = adapter.build_nano3_fixture_k230_monotonic_authority_adapter_request(
        profile=profile,
        operation="current",
        issued_at_utc=100,
        request_id=_REQUEST_IDS[0],
    )
    envelope = exchange(request.record_bytes)

    bad_signature = bytearray(envelope)
    bad_signature[-5] ^= 1
    with pytest.raises(adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError):
        adapter.verify_nano3_fixture_k230_monotonic_authority_adapter_response(
            envelope_bytes=bytes(bad_signature),
            request=request,
            profile=profile,
            verification_time_utc=100,
        )

    spliced = _resign_envelope(
        envelope,
        private,
        lambda value: value.__setitem__("request_id", _REQUEST_IDS[1]),
    )
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="request binding",
    ):
        adapter.verify_nano3_fixture_k230_monotonic_authority_adapter_response(
            envelope_bytes=spliced,
            request=request,
            profile=profile,
            verification_time_utc=100,
        )


def test_signed_semantic_counter_and_payload_splices_refuse() -> None:
    private, profile, _state, _client, exchange, _read, _advance = _runtime()
    current = adapter.build_nano3_fixture_k230_monotonic_authority_adapter_request(
        profile=profile,
        operation="current",
        issued_at_utc=100,
        request_id=_REQUEST_IDS[0],
    )
    current_envelope = exchange(current.record_bytes)
    drifted = _resign_envelope(
        current_envelope,
        private,
        lambda value: value.__setitem__("counter_after", 1),
    )
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="current response semantics",
    ):
        adapter.verify_nano3_fixture_k230_monotonic_authority_adapter_response(
            envelope_bytes=drifted,
            request=current,
            profile=profile,
            verification_time_utc=100,
        )

    signing = adapter.build_nano3_fixture_k230_monotonic_authority_adapter_request(
        profile=profile,
        operation="sign",
        issued_at_utc=100,
        request_id=_REQUEST_IDS[1],
        payload=b"payload",
    )
    signing_envelope = exchange(signing.record_bytes)
    payload_drift = _resign_envelope(
        signing_envelope,
        private,
        lambda value: value.__setitem__("payload_sha256", "f" * 64),
    )
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="payload digest",
    ):
        adapter.verify_nano3_fixture_k230_monotonic_authority_adapter_response(
            envelope_bytes=payload_drift,
            request=signing,
            profile=profile,
            verification_time_utc=100,
        )


def test_lifetime_identity_operation_and_false_claims_are_exact() -> None:
    private = Ed25519PrivateKey.from_private_bytes(b"a" * 32)
    profile = _profile(private)
    request = adapter.build_nano3_fixture_k230_monotonic_authority_adapter_request(
        profile=profile,
        operation="current",
        issued_at_utc=100,
        request_id=_REQUEST_IDS[0],
    )
    mapping = json.loads(request.record_bytes)

    for mutate, match in (
        (lambda value: value.__setitem__("authority_id", "other"), "identity differs"),
        (lambda value: value.__setitem__("expires_at_utc", 106), "live window"),
        (
            lambda value: value["claims"].__setitem__("authorizes_mutation", True),
            "runtime claims",
        ),
        (lambda value: value.__setitem__("operation", "erase"), "operation"),
    ):
        changed = json.loads(request.record_bytes)
        mutate(changed)
        with pytest.raises(
            adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
            match=match,
        ):
            adapter.parse_nano3_fixture_k230_monotonic_authority_adapter_request(
                record_bytes=_canonical(changed),
                profile=profile,
                verification_time_utc=100,
            )

    mapping["unexpected"] = False
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="unknown or missing",
    ):
        adapter.parse_nano3_fixture_k230_monotonic_authority_adapter_request(
            record_bytes=_canonical(mapping),
            profile=profile,
            verification_time_utc=100,
        )


def test_compare_and_advance_mismatch_and_nonadjacent_result_fail_closed() -> None:
    private, profile, state, _client, _exchange, read, advance = _runtime()
    request = adapter.build_nano3_fixture_k230_monotonic_authority_adapter_request(
        profile=profile,
        operation="advance",
        issued_at_utc=100,
        request_id=_REQUEST_IDS[0],
        expected_counter=0,
        transition_request_sha256=hashlib.sha256(b"transition").hexdigest(),
    )
    state["counter"] = 1
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="differs before",
    ):
        adapter.handle_nano3_fixture_k230_monotonic_authority_adapter_request(
            request_bytes=request.record_bytes,
            profile=profile,
            counter_reader=read,
            counter_advancer=advance,
            signer=private.sign,
            clock=lambda: 100,
        )
    assert state["advances"] == []

    state["counter"] = 0

    def skip(_generation: str, _expected: int, _request_sha256: str) -> int:
        state["counter"] = 2
        return 2

    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="exactly once",
    ):
        adapter.handle_nano3_fixture_k230_monotonic_authority_adapter_request(
            request_bytes=request.record_bytes,
            profile=profile,
            counter_reader=read,
            counter_advancer=skip,
            signer=private.sign,
            clock=lambda: 100,
        )


def test_wrong_adapter_signer_and_exchange_failure_refuse() -> None:
    _private, _profile_value, _state, client, _exchange, _read, _advance = _runtime(
        wrong_response_signer=True
    )
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="pinned authority key",
    ):
        client.current()

    private = Ed25519PrivateKey.from_private_bytes(b"a" * 32)
    ids = iter(_REQUEST_IDS)
    failed = adapter.Nano3FixtureK230MonotonicAuthorityAdapterClient(
        profile=_profile(private),
        exchange=lambda _request: (_ for _ in ()).throw(OSError("offline")),
        clock=lambda: 100,
        request_id=lambda: next(ids),
    )
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="exchange failed",
    ):
        failed.current()


def test_client_refuses_request_id_reuse_inside_live_window() -> None:
    private, profile, state, _client, exchange, _read, _advance = _runtime()
    client = adapter.Nano3FixtureK230MonotonicAuthorityAdapterClient(
        profile=profile,
        exchange=exchange,
        clock=lambda: 100,
        request_id=lambda: _REQUEST_IDS[0],
    )

    assert client.current() == 0
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="reused",
    ):
        client.current()
    assert len(state["requests"]) == 1


def test_constructor_inaccessible_claims_remain_false() -> None:
    private, profile, _state, client, _exchange, _read, _advance = _runtime()
    response = client._call("sign", payload=b"payload")

    guarded_profile = {
        item.name: item
        for item in fields(profile)
        if item.name.endswith("_proven") or item.name.startswith("authorizes_")
    }
    guarded_response = {
        item.name: item
        for item in fields(response)
        if item.name.endswith("_proven") or item.name.startswith("authorizes_")
    }
    assert guarded_profile and guarded_response
    assert all(not item.init for item in (*guarded_profile.values(), *guarded_response.values()))
    assert all(getattr(profile, name) is False for name in guarded_profile)
    assert all(getattr(response, name) is False for name in guarded_response)

    replace_error = TypeError if sys.version_info >= (3, 13) else ValueError
    with pytest.raises(replace_error):
        replace(profile, hardware_counter_proven=True)
    private.public_key().verify(response.payload_signature, b"payload")

    object.__setattr__(profile, "signed_responses_required", False)
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="weakens",
    ):
        adapter.validate_nano3_fixture_k230_monotonic_authority_adapter_profile(profile)


def test_adapter_profile_is_derived_through_complete_package_trust_pin(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, package_profile, _envelope, _payloads, built = _package_case(
        tmp_path, monkeypatch
    )
    profile = adapter.load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=item.profile.deployment_authority_public_key,
    )

    assert profile.authority_profile == item.profile.monotonic_authority
    assert profile.journal_generation_id == item.profile.journal_generation_id
    assert profile.counter_resource_id == package_profile.counter_resource_id
    assert profile.signer_resource_id == package_profile.signer_resource_id
    assert profile.hardware_counter_proven is False
    assert profile.production_key_custody_proven is False

    wrong_pin = Ed25519PrivateKey.from_private_bytes(b"w" * 32)
    with pytest.raises(
        adapter.Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
        match="package failed closed",
    ):
        adapter.load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=_raw_public(wrong_pin),
        )
