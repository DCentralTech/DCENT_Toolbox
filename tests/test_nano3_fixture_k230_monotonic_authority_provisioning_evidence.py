# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_provisioning_evidence as evidence,
)
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_event_log_evidence as event_log_evidence,
)
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_image_profile as image_profile,
)
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_quote_evidence as quote_evidence,
)


_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_package_case = _PACKAGE_TEST["_case"]
_EVENT_LOG_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_event_log_evidence.py"))
)
_firmware_log = _EVENT_LOG_TEST["_firmware_log"]
_userspace_log = _EVENT_LOG_TEST["_userspace_log"]
_baseline = _EVENT_LOG_TEST["_baseline"]


def _public(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def _quote(package, profile, challenge: bytes) -> bytes:
    payloads = dict(package.payloads)
    measured_image = image_profile.parse_nano3_fixture_k230_monotonic_authority_image_profile(
        profile_bytes=payloads["image_profile"],
        expected_authority_id=profile.authority_id,
        expected_journal_generation_id=profile.journal_generation_id,
    )
    manifest_sha = hashlib.sha256(package.envelope.record_bytes).hexdigest()
    pcr_values = quote_evidence.expected_nano3_fixture_k230_monotonic_authority_pcr_values(
        image_profile=measured_image,
        package_manifest_sha256=manifest_sha,
    )
    return quote_evidence.build_nano3_fixture_k230_monotonic_authority_quote_evidence(
        package_bytes=package.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        evidence_id="00000000-0000-4000-8000-000000000911",
        collected_at_utc=profile.issued_at_utc + 5,
        nonce=challenge,
        quote_artifacts=quote_evidence.Nano3FixtureK230MonotonicAuthorityQuoteArtifacts(
            quote_message=b"synthetic-provisioning-quote",
            quote_signature=b"synthetic-provisioning-quote-signature",
            pcr_values=pcr_values,
        ),
    )


def _quote_checker(_request) -> bytes:
    return b"synthetic-pinned-checkquote-success\n"


def _package_with_event_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    firmware = _firmware_log()
    userspace = _userspace_log()
    baseline = _baseline(firmware, userspace)
    item, controller, profile, package_envelope, payloads, package = _package_case(
        tmp_path,
        monkeypatch,
        image_profile_transform=lambda measured: replace(
            measured, baseline_pcrs=baseline
        ),
    )
    replay = event_log_evidence.build_nano3_fixture_k230_monotonic_authority_event_log_evidence(
        package_bytes=package.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        evidence_id="00000000-0000-4000-8000-000000000912",
        collected_at_utc=profile.issued_at_utc + 4,
        firmware_event_log=firmware,
        systemd_userspace_event_log=userspace,
    )
    return item, controller, profile, package_envelope, payloads, package, replay


def _case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    item, _controller, profile, _envelope, _payloads, package, event_log = (
        _package_with_event_log(tmp_path, monkeypatch)
    )
    witness_1 = Ed25519PrivateKey.generate()
    witness_2 = Ed25519PrivateKey.generate()
    counter = [41]
    challenge = bytes(range(1, 33))
    quote = _quote(package, profile, challenge)
    transitions: list[tuple[str, int, str]] = []

    def read(generation_id: str) -> int:
        assert generation_id == profile.journal_generation_id
        return counter[0]

    def advance(generation_id: str, before: int, request_sha256: str) -> int:
        assert generation_id == profile.journal_generation_id
        assert before == counter[0]
        assert request_sha256 != "0" * 64
        assert len(bytes.fromhex(request_sha256)) == 32
        transitions.append((generation_id, before, request_sha256))
        counter[0] += 1
        return counter[0]

    envelope = evidence.build_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
        package_bytes=package.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        ceremony_id="00000000-0000-4000-8000-000000000901",
        challenge=challenge,
        witness_1_public_key=_public(witness_1),
        witness_2_public_key=_public(witness_2),
        counter_reader=read,
        counter_advancer=advance,
        authority_signer=item.authority_private.sign,
        trusted_time_clock=lambda: profile.issued_at_utc + 10,
        trusted_time_uncertainty=lambda: 26,
        witness_1_signer=witness_1.sign,
        witness_2_signer=witness_2.sign,
        event_log_evidence_bytes=event_log,
        quote_evidence_bytes=quote,
        quote_checker=_quote_checker,
    )
    return item, profile, package, witness_1, witness_2, counter, transitions, envelope


def test_live_ceremony_consumes_one_step_and_round_trips_two_witness_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, profile, package, witness_1, witness_2, counter, transitions, envelope = _case(
        tmp_path, monkeypatch
    )

    assert counter == [42]
    assert len(transitions) == 1
    assert envelope.evidence.counter_before == 41
    assert envelope.evidence.counter_after == 42
    assert envelope.evidence.package_sha256 == hashlib.sha256(package.package_bytes).hexdigest()
    assert envelope.evidence.authority_image_sha256 == profile.authority_image_sha256
    assert envelope.evidence.event_log_evidence_sha256 == hashlib.sha256(
        envelope.event_log_evidence_bytes
    ).hexdigest()
    assert envelope.evidence.live_authority_signature != b"\x00" * 64
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []

    verified = evidence.verify_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
        envelope=envelope,
        package_bytes=package.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        pinned_witness_1_public_key=_public(witness_1),
        pinned_witness_2_public_key=_public(witness_2),
        quote_checker=_quote_checker,
    )
    encoded = (
        evidence.canonical_nano3_fixture_k230_monotonic_authority_provisioning_envelope_bytes(
            envelope
        )
    )
    parsed = evidence.parse_nano3_fixture_k230_monotonic_authority_provisioning_envelope(
        envelope_bytes=encoded,
        package_bytes=package.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        pinned_witness_1_public_key=_public(witness_1),
        pinned_witness_2_public_key=_public(witness_2),
        quote_checker=_quote_checker,
    )

    assert verified == envelope
    assert parsed == envelope
    assert encoded.endswith(b"\n")
    assert json.loads(encoded)["schema"].endswith("provisioning-envelope.v3")


def test_only_verified_replay_claim_is_true_and_other_claims_are_inaccessible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    *_unused, envelope = _case(tmp_path, monkeypatch)

    for value in (envelope.evidence, envelope):
        claims = {
            field.name: field
            for field in fields(value)
            if (
                field.name.endswith("_proven")
                and field.name
                not in {
                    "pcr_policy_match_proven",
                    "baseline_event_log_replay_proven",
                }
            )
            or field.name.startswith("authorizes_")
        }
        assert claims
        assert all(not field.init for field in claims.values())
        assert all(getattr(value, name) is False for name in claims)
        assert value.pcr_policy_match_proven is True
        assert value.baseline_event_log_replay_proven is True


def test_wrong_external_witness_pin_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, profile, package, _witness_1, witness_2, _counter, _transitions, envelope = (
        _case(tmp_path, monkeypatch)
    )

    with pytest.raises(
        evidence.Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError,
        match="differs|distinct",
    ):
        evidence.verify_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
            envelope=envelope,
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            pinned_witness_1_public_key=_public(Ed25519PrivateKey.generate()),
            pinned_witness_2_public_key=_public(witness_2),
            quote_checker=_quote_checker,
        )


def test_quote_failure_refuses_before_counter_or_time_callbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, profile, _envelope, _payloads, package, event_log = (
        _package_with_event_log(tmp_path, monkeypatch)
    )
    witness_1 = Ed25519PrivateKey.generate()
    witness_2 = Ed25519PrivateKey.generate()
    challenge = bytes(range(1, 33))
    quote = _quote(package, profile, challenge)
    calls: list[str] = []

    def reject_quote(_request):
        raise RuntimeError("quote rejected")

    with pytest.raises(
        evidence.Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError,
        match="quote failed closed",
    ):
        evidence.build_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            ceremony_id="00000000-0000-4000-8000-000000000901",
            challenge=challenge,
            witness_1_public_key=_public(witness_1),
            witness_2_public_key=_public(witness_2),
            counter_reader=lambda _generation: calls.append("read"),
            counter_advancer=lambda *_args: calls.append("advance"),
            authority_signer=item.authority_private.sign,
            trusted_time_clock=lambda: calls.append("clock"),
            trusted_time_uncertainty=lambda: calls.append("uncertainty"),
            witness_1_signer=witness_1.sign,
            witness_2_signer=witness_2.sign,
            event_log_evidence_bytes=event_log,
            quote_evidence_bytes=quote,
            quote_checker=reject_quote,
        )

    assert calls == []


def test_event_log_failure_refuses_before_quote_counter_or_time_callbacks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, profile, _envelope, _payloads, package, event_log = (
        _package_with_event_log(tmp_path, monkeypatch)
    )
    witness_1 = Ed25519PrivateKey.generate()
    witness_2 = Ed25519PrivateKey.generate()
    challenge = bytes(range(1, 33))
    quote = _quote(package, profile, challenge)
    calls: list[str] = []

    with pytest.raises(
        evidence.Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError,
        match="event-log replay failed closed",
    ):
        evidence.build_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            ceremony_id="00000000-0000-4000-8000-000000000901",
            challenge=challenge,
            witness_1_public_key=_public(witness_1),
            witness_2_public_key=_public(witness_2),
            counter_reader=lambda _generation: calls.append("read"),
            counter_advancer=lambda *_args: calls.append("advance"),
            authority_signer=item.authority_private.sign,
            trusted_time_clock=lambda: calls.append("clock"),
            trusted_time_uncertainty=lambda: calls.append("uncertainty"),
            witness_1_signer=witness_1.sign,
            witness_2_signer=witness_2.sign,
            event_log_evidence_bytes=event_log + b"x",
            quote_evidence_bytes=quote,
            quote_checker=lambda _request: calls.append("quote"),
        )

    assert calls == []


def test_record_or_live_signature_tampering_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, profile, package, witness_1, witness_2, _counter, _transitions, envelope = (
        _case(tmp_path, monkeypatch)
    )
    changed = replace(
        envelope,
        evidence=replace(
            envelope.evidence,
            live_authority_signature=b"x" + envelope.evidence.live_authority_signature[1:],
        ),
    )

    with pytest.raises(
        evidence.Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError,
        match="differs",
    ):
        evidence.verify_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
            envelope=changed,
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            pinned_witness_1_public_key=_public(witness_1),
            pinned_witness_2_public_key=_public(witness_2),
            quote_checker=_quote_checker,
        )


def test_valid_alternate_event_log_record_is_bound_to_counter_and_witnesses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, profile, package, witness_1, witness_2, _counter, _transitions, envelope = (
        _case(tmp_path, monkeypatch)
    )
    alternate = (
        event_log_evidence.build_nano3_fixture_k230_monotonic_authority_event_log_evidence(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            evidence_id="00000000-0000-4000-8000-000000000913",
            collected_at_utc=profile.issued_at_utc + 4,
            firmware_event_log=_firmware_log(),
            systemd_userspace_event_log=_userspace_log(),
        )
    )
    changed = replace(envelope, event_log_evidence_bytes=alternate)

    with pytest.raises(
        evidence.Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError,
        match="differs",
    ):
        evidence.verify_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
            envelope=changed,
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            pinned_witness_1_public_key=_public(witness_1),
            pinned_witness_2_public_key=_public(witness_2),
            quote_checker=_quote_checker,
        )


@pytest.mark.parametrize(
    ("clock_delta", "uncertainty", "match"),
    [
        (-1, 0, "trusted-time"),
        (1, 27, "trusted-time"),
    ],
)
def test_stale_or_over_uncertain_live_time_refuses_before_counter_advance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    clock_delta: int,
    uncertainty: int,
    match: str,
) -> None:
    item, _controller, profile, _envelope, _payloads, package, event_log = (
        _package_with_event_log(tmp_path, monkeypatch)
    )
    witness_1 = Ed25519PrivateKey.generate()
    witness_2 = Ed25519PrivateKey.generate()
    advances: list[str] = []
    challenge = bytes(range(1, 33))
    quote = _quote(package, profile, challenge)

    with pytest.raises(
        evidence.Nano3FixtureK230MonotonicAuthorityProvisioningEvidenceError,
        match=match,
    ):
        evidence.build_nano3_fixture_k230_monotonic_authority_provisioning_evidence(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            ceremony_id="00000000-0000-4000-8000-000000000901",
            challenge=challenge,
            witness_1_public_key=_public(witness_1),
            witness_2_public_key=_public(witness_2),
            counter_reader=lambda _generation: 10,
            counter_advancer=lambda *_args: advances.append("advance"),
            authority_signer=item.authority_private.sign,
            trusted_time_clock=lambda: profile.issued_at_utc + clock_delta,
            trusted_time_uncertainty=lambda: uncertainty,
            witness_1_signer=witness_1.sign,
            witness_2_signer=witness_2.sign,
            event_log_evidence_bytes=event_log,
            quote_evidence_bytes=quote,
            quote_checker=_quote_checker,
        )

    assert advances == []
