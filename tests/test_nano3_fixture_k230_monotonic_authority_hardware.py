# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA,
    Nano3FixtureK230MonotonicAuthorityProfile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_hardware import (
    Nano3FixtureK230MonotonicAuthorityHardware,
    Nano3FixtureK230MonotonicAuthorityHardwareError,
)


def _public(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def _profile(private: Ed25519PrivateKey) -> Nano3FixtureK230MonotonicAuthorityProfile:
    authority_public = _public(private)
    controller_public = _public(Ed25519PrivateKey.from_private_bytes(b"c" * 32))
    return Nano3FixtureK230MonotonicAuthorityProfile(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA,
        authority_id="authority-1",
        endpoint_url="https://counter.fixture.example:9443/v1/nano3/acquisition-checkpoints",
        authority_key_id="ed25519-sha256:" + hashlib.sha256(authority_public).hexdigest(),
        authority_public_key=authority_public,
        controller_key_id="ed25519-sha256:" + hashlib.sha256(controller_public).hexdigest(),
        controller_public_key=controller_public,
        tls_server_spki_sha256="a" * 64,
        controller_tls_client_spki_sha256="b" * 64,
    )


def _hardware(*, wrong_signer: bool = False):
    private = Ed25519PrivateKey.from_private_bytes(b"a" * 32)
    state = {"counter": 0, "advance_calls": []}

    def read(generation: str) -> int:
        assert generation == "generation-1"
        return state["counter"]

    def advance(generation: str, expected: int, request_sha: str) -> int:
        assert generation == "generation-1"
        state["advance_calls"].append((expected, request_sha))
        state["counter"] += 1
        return state["counter"]

    signer_key = Ed25519PrivateKey.from_private_bytes(b"z" * 32) if wrong_signer else private
    hardware = Nano3FixtureK230MonotonicAuthorityHardware(
        authority_profile=_profile(private),
        journal_generation_id="generation-1",
        counter_reader=read,
        counter_advancer=advance,
        signer=signer_key.sign,
    )
    return hardware, state


def test_exact_compare_advance_and_signing_boundary() -> None:
    hardware, state = _hardware()
    digest = hashlib.sha256(b"request").hexdigest()
    assert hardware.current() == 0
    assert hardware.advance(expected_counter=0, request_sha256=digest) == 1
    assert state["advance_calls"] == [(0, digest)]
    assert len(hardware.sign(b"checkpoint")) == 64
    posture = hardware.posture
    assert posture.observed_counter == 1
    assert posture.hardware_backed_counter_required is True
    assert posture.hardware_backed_counter_proven is False
    assert posture.rollback_protection_proven is False
    assert posture.production_key_custody_proven is False
    assert posture.authorizes_device_contact is False
    assert posture.authorizes_mutation is False


def test_counter_mismatch_and_nonadjacent_result_fail_closed() -> None:
    hardware, state = _hardware()
    digest = hashlib.sha256(b"request").hexdigest()
    state["counter"] = 1
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityHardwareError, match="differs before"):
        hardware.advance(expected_counter=0, request_sha256=digest)

    state["counter"] = 0

    def bad_advance(_generation: str, _expected: int, _request_sha: str) -> int:
        state["counter"] = 2
        return 2

    hardware._advancer = bad_advance  # type: ignore[attr-defined]
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityHardwareError, match="exactly once"):
        hardware.advance(expected_counter=0, request_sha256=digest)


def test_bad_inputs_callback_failures_and_wrong_signer_fail_closed() -> None:
    hardware, _state = _hardware(wrong_signer=True)
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityHardwareError, match="pinned key"):
        hardware.sign(b"payload")
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityHardwareError, match="SHA-256"):
        hardware.advance(expected_counter=0, request_sha256="bad")
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityHardwareError, match="nonempty"):
        hardware.sign(b"")


def test_fresh_post_read_detects_counter_drift() -> None:
    private = Ed25519PrivateKey.from_private_bytes(b"a" * 32)
    reads = iter((0, 2))
    hardware = Nano3FixtureK230MonotonicAuthorityHardware(
        authority_profile=_profile(private),
        journal_generation_id="generation-1",
        counter_reader=lambda _generation: next(reads),
        counter_advancer=lambda _generation, _expected, _request: 1,
        signer=private.sign,
    )
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityHardwareError, match="post-advance"):
        hardware.advance(
            expected_counter=0,
            request_sha256=hashlib.sha256(b"request").hexdigest(),
        )
