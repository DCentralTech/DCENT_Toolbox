# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import base64
import hashlib
import json
import runpy
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_time_protocol as timep


_PRIVATE = Ed25519PrivateKey.from_private_bytes(b"t" * 32)
_PUBLIC = _PRIVATE.public_key().public_bytes(
    serialization.Encoding.Raw,
    serialization.PublicFormat.Raw,
)
_KEY_ID = "ed25519-sha256:" + hashlib.sha256(_PUBLIC).hexdigest()
_REQUEST_ID = "00000000-0000-4000-8000-000000000901"
_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_package_case = _PACKAGE_TEST["_case"]


def _profile(**changes) -> timep.Nano3FixtureK230MonotonicAuthorityTimeProfile:
    values = {
        "time_source_id": "ptp:authority-clock-1",
        "time_source_key_id": _KEY_ID,
        "time_source_public_key": _PUBLIC,
        "maximum_uncertainty_ms": 100,
        "maximum_round_trip_ms": 1_000,
    }
    values.update(changes)
    return timep.Nano3FixtureK230MonotonicAuthorityTimeProfile(**values)


def _request(
    profile: timep.Nano3FixtureK230MonotonicAuthorityTimeProfile | None = None,
    *,
    request_id: str = _REQUEST_ID,
    challenge: bytes = b"c" * 32,
) -> timep.Nano3FixtureK230MonotonicAuthorityTimeRequest:
    return timep.build_nano3_fixture_k230_monotonic_authority_time_request(
        profile=_profile() if profile is None else profile,
        request_id=request_id,
        challenge=challenge,
    )


def _response(
    request: timep.Nano3FixtureK230MonotonicAuthorityTimeRequest,
    profile: timep.Nano3FixtureK230MonotonicAuthorityTimeProfile | None = None,
    *,
    observed: int = 1_787_465_602,
    uncertainty: int = 20,
) -> bytes:
    return timep.handle_nano3_fixture_k230_monotonic_authority_time_request(
        request_bytes=request.record_bytes,
        profile=_profile() if profile is None else profile,
        clock=lambda: observed,
        uncertainty=lambda: uncertainty,
        signer=_PRIVATE.sign,
    )


class _Values:
    def __init__(self, values):
        self._values = iter(values)

    def __call__(self):
        return next(self._values)


def _clock(
    *,
    observed,
    monotonic,
    request_ids=None,
    challenges=None,
    profile: timep.Nano3FixtureK230MonotonicAuthorityTimeProfile | None = None,
):
    selected = _profile() if profile is None else profile
    source = _Values(observed)

    def exchange(request_bytes: bytes) -> bytes:
        return timep.handle_nano3_fixture_k230_monotonic_authority_time_request(
            request_bytes=request_bytes,
            profile=selected,
            clock=source,
            uncertainty=lambda: 20,
            signer=_PRIVATE.sign,
        )

    return timep.Nano3FixtureK230MonotonicAuthorityTrustedUtcClock(
        profile=selected,
        exchange=exchange,
        request_id=_Values(
            request_ids
            if request_ids is not None
            else (
                "00000000-0000-4000-8000-000000000911",
                "00000000-0000-4000-8000-000000000912",
                "00000000-0000-4000-8000-000000000913",
            )
        ),
        challenge=_Values(
            challenges if challenges is not None else (b"1" * 32, b"2" * 32, b"3" * 32)
        ),
        monotonic_ns=_Values(monotonic),
    )


def test_fresh_request_signed_sample_round_trip() -> None:
    profile = _profile()
    request = _request(profile)
    parsed = timep.parse_nano3_fixture_k230_monotonic_authority_time_request(
        request_bytes=request.record_bytes,
        profile=profile,
    )
    sample = timep.verify_nano3_fixture_k230_monotonic_authority_time_response(
        response_bytes=_response(request, profile),
        request=parsed,
        profile=profile,
    )

    assert parsed == request
    assert sample.request_id == request.request_id
    assert sample.request_record_sha256 == hashlib.sha256(request.record_bytes).hexdigest()
    assert sample.observed_at_utc == 1_787_465_602
    assert sample.uncertainty_ms == 20
    assert sample.signature_verified is True
    assert sample.fresh_challenge_verified is True
    assert sample.trusted_time_source_proven is False
    assert sample.production_key_custody_proven is False
    assert sample.authorizes_device_contact is False
    assert sample.authorizes_mutation is False


def test_response_for_different_fresh_challenge_is_refused() -> None:
    original = _request()
    different = _request(
        request_id="00000000-0000-4000-8000-000000000902",
        challenge=b"d" * 32,
    )
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="identity or challenge binding differs",
    ):
        timep.verify_nano3_fixture_k230_monotonic_authority_time_response(
            response_bytes=_response(different),
            request=original,
            profile=_profile(),
        )


def test_tampered_response_signature_is_refused() -> None:
    request = _request()
    value = json.loads(_response(request))
    signature = bytearray(base64.b64decode(value["signature_base64"]))
    signature[0] ^= 1
    value["signature_base64"] = base64.b64encode(signature).decode("ascii")
    tampered = (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="signature is invalid",
    ):
        timep.verify_nano3_fixture_k230_monotonic_authority_time_response(
            response_bytes=tampered,
            request=request,
            profile=_profile(),
        )


def test_wrong_adapter_signer_and_excess_uncertainty_are_refused() -> None:
    request = _request()
    wrong = Ed25519PrivateKey.from_private_bytes(b"w" * 32)
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="does not match the pinned key",
    ):
        timep.handle_nano3_fixture_k230_monotonic_authority_time_request(
            request_bytes=request.record_bytes,
            profile=_profile(),
            clock=lambda: 1_787_465_602,
            uncertainty=lambda: 20,
            signer=wrong.sign,
        )
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="uncertainty.*outside",
    ):
        _response(request, uncertainty=101)


def test_profile_key_binding_and_bounds_are_exact() -> None:
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="key ID differs",
    ):
        timep.validate_nano3_fixture_k230_monotonic_authority_time_profile(
            _profile(time_source_key_id="ed25519-sha256:" + "0" * 64)
        )
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="maximum uncertainty.*outside",
    ):
        timep.validate_nano3_fixture_k230_monotonic_authority_time_profile(
            _profile(maximum_uncertainty_ms=1_001)
        )


def test_time_profile_is_derived_through_complete_package_trust_pin(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, package_profile, _envelope, _payloads, built = _package_case(
        tmp_path, monkeypatch
    )
    profile = timep.load_nano3_fixture_k230_monotonic_authority_time_profile_from_package(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=item.profile.deployment_authority_public_key,
    )

    assert profile.time_source_id == package_profile.trusted_time_source_id
    assert profile.time_source_key_id == item.profile.monotonic_authority.authority_key_id
    assert profile.time_source_public_key == item.profile.monotonic_authority.authority_public_key
    assert profile.maximum_uncertainty_ms == 100
    assert profile.maximum_round_trip_ms == 1_000
    assert profile.trusted_time_source_proven is False
    assert profile.production_key_custody_proven is False

    wrong_pin = Ed25519PrivateKey.from_private_bytes(b"w" * 32).public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="package failed closed",
    ):
        timep.load_nano3_fixture_k230_monotonic_authority_time_profile_from_package(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=wrong_pin,
        )


def test_client_accepts_bounded_non_decreasing_signed_samples() -> None:
    clock = _clock(
        observed=(1_787_465_602, 1_787_465_603, 1_787_465_604),
        monotonic=(0, 20_000_000, 1_000_000_000, 1_020_000_000, 2_000_000_000, 2_020_000_000),
    )
    assert [clock(), clock(), clock()] == [1_787_465_602, 1_787_465_603, 1_787_465_604]


def test_client_refuses_signed_rollback_and_forward_jump() -> None:
    rollback = _clock(
        observed=(1_787_465_602, 1_787_465_601),
        monotonic=(0, 1_000_000, 1_000_000_000, 1_001_000_000),
    )
    assert rollback() == 1_787_465_602
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="signed source rolled back",
    ):
        rollback()

    jump = _clock(
        observed=(1_787_465_602, 1_787_465_620),
        monotonic=(0, 1_000_000, 1_000_000_000, 1_001_000_000),
    )
    assert jump() == 1_787_465_602
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="jumped beyond local monotonic bounds",
    ):
        jump()


def test_client_refuses_slow_response_and_reused_request_id() -> None:
    slow = _clock(
        observed=(1_787_465_602,),
        monotonic=(0, 1_000_000_001),
    )
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="round-trip deadline",
    ):
        slow()

    reused = _clock(
        observed=(1_787_465_602, 1_787_465_602),
        monotonic=(0, 1_000_000, 2_000_000, 3_000_000),
        request_ids=(_REQUEST_ID, _REQUEST_ID),
        challenges=(b"1" * 32, b"2" * 32),
    )
    assert reused() == 1_787_465_602
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="request ID was reused",
    ):
        reused()


def test_noncanonical_duplicate_and_runtime_claim_requests_are_refused() -> None:
    profile = _profile()
    request = _request(profile)
    duplicate = request.record_bytes.replace(
        b'{"challenge_base64"',
        b'{"schema":"duplicate","challenge_base64"',
        1,
    )
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="duplicate key",
    ):
        timep.parse_nano3_fixture_k230_monotonic_authority_time_request(
            request_bytes=duplicate,
            profile=profile,
        )

    value = json.loads(request.record_bytes)
    value["claims"]["authorizes_mutation"] = True
    claimed = (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")
    with pytest.raises(
        timep.Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        match="runtime claims",
    ):
        timep.parse_nano3_fixture_k230_monotonic_authority_time_request(
            request_bytes=claimed,
            profile=profile,
        )
