# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_deployment_profile as deployment


_SESSION_TEST = runpy.run_path(str(Path(__file__).with_name("test_nano3_fixture_k230_session.py")))
_environment = _SESSION_TEST["_environment"]


def _raw_public_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _key_id(public_key: bytes) -> str:
    return "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()


def _case(tmp_path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    base = _environment(tmp_path, monkeypatch)
    authority_private = Ed25519PrivateKey.generate()
    authority_public = _raw_public_key(authority_private)
    deployment_private = Ed25519PrivateKey.generate()
    deployment_public = _raw_public_key(deployment_private)
    monotonic = deployment.Nano3FixtureK230MonotonicAuthorityProfile(
        schema=deployment.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA,
        authority_id="nano3-monotonic-authority-1",
        endpoint_url=(
            "https://counter-1.production.dcent.test:9444"
            + deployment.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH
        ),
        authority_key_id=_key_id(authority_public),
        authority_public_key=authority_public,
        controller_key_id=base.agent.endpoint_profile.requester_key_id,
        controller_public_key=base.agent.endpoint_profile.requester_public_key,
        tls_server_spki_sha256="b" * 64,
        controller_tls_client_spki_sha256="c" * 64,
    )
    profile = deployment.Nano3FixtureK230ControllerDeploymentProfile(
        schema=deployment.NANO3_FIXTURE_K230_CONTROLLER_DEPLOYMENT_PROFILE_SCHEMA,
        deployment_id="00000000-0000-4000-8000-000000000701",
        deployment_revision=1,
        fixture_asset_id=base.agent.endpoint_profile.fixture_asset_id,
        controller_firmware_sha256=(base.agent.endpoint_profile.controller_firmware_sha256),
        controller_image_sha256="1" * 64,
        controller_boot_chain_sha256="2" * 64,
        service_artifact_sha256="3" * 64,
        immutable_config_sha256="4" * 64,
        journal_storage_identity_sha256="5" * 64,
        journal_generation_id="00000000-0000-4000-8000-000000000702",
        service_account="dcent-fixture",
        endpoint_profile_sha256=deployment.nano3_fixture_mutation_profile_sha256(
            base.agent.endpoint_profile
        ),
        acquisition_profile_sha256=base.ticket.profile_sha256,
        monotonic_authority=monotonic,
        deployment_authority_key_id=_key_id(deployment_public),
        deployment_authority_public_key=deployment_public,
    )
    return SimpleNamespace(
        base=base,
        authority_private=authority_private,
        deployment_private=deployment_private,
        profile=profile,
    )


def _build(item: SimpleNamespace):
    return deployment.build_nano3_fixture_k230_controller_deployment_envelope(
        profile=item.profile,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.deployment_private.sign,
    )


def test_signed_profile_exactly_binds_controller_endpoint_acquisition_and_authority(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    envelope = _build(item)
    verified = deployment.verify_nano3_fixture_k230_controller_deployment_envelope(
        record_bytes=envelope.record_bytes,
        signature=envelope.signature,
        expected_profile=item.profile,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
    )
    parsed = json.loads(envelope.record_bytes)

    assert verified == envelope
    assert parsed["deployment_id"] == item.profile.deployment_id
    assert parsed["controller"]["journal_generation_id"] == (item.profile.journal_generation_id)
    assert parsed["monotonic_authority"]["requirements"] == {
        "durable_append": True,
        "hardware_backed_counter": True,
        "mtls": True,
        "online_current_read": True,
        "rollback_protection": True,
    }
    assert parsed["requirements"] == {
        "dedicated_service_account": True,
        "durable_audit": True,
        "immutable_config": True,
        "read_only_rootfs": True,
        "verified_boot": True,
    }
    assert item.profile.deployment_authority_public_key not in envelope.record_bytes
    assert item.profile.monotonic_authority.authority_public_key not in envelope.record_bytes
    assert (
        deployment.nano3_fixture_k230_controller_deployment_profile_sha256(
            item.profile,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
        )
        == hashlib.sha256(envelope.record_bytes).hexdigest()
    )
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


def test_profile_proof_and_authority_claims_are_constructor_inaccessible(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    envelope = _build(item)
    for value in (item.profile, item.profile.monotonic_authority, envelope):
        guarded = {
            field.name: field
            for field in fields(value)
            if field.name.endswith("_proven") or field.name.startswith("authorizes_")
        }
        assert guarded
        assert all(not field.init for field in guarded.values())
        assert all(getattr(value, name) is False for name in guarded)


@pytest.mark.parametrize(
    ("field_name", "replacement", "match"),
    [
        ("schema", "wrong", "schema mismatch"),
        ("deployment_id", "wrong", "must be a UUID"),
        ("deployment_revision", 0, "positive bounded"),
        ("fixture_asset_id", "wrong-fixture", "identities differ"),
        ("controller_image_sha256", "0" * 64, "nonzero SHA-256"),
        ("journal_generation_id", "wrong", "must be a UUID"),
        ("service_account", "bad account", "bounded ASCII"),
        ("endpoint_profile_sha256", "a" * 64, "identities differ"),
        ("acquisition_profile_sha256", "a" * 64, "identities differ"),
    ],
)
def test_invalid_or_cross_deployment_profile_refuses_before_signing(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    field_name: str,
    replacement: object,
    match: str,
) -> None:
    item = _case(tmp_path, monkeypatch)
    changed = replace(item.profile, **{field_name: replacement})
    calls = []

    with pytest.raises(deployment.Nano3FixtureK230DeploymentProfileError, match=match):
        deployment.build_nano3_fixture_k230_controller_deployment_envelope(
            profile=changed,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            signer=lambda value: calls.append(value),
        )

    assert calls == []
    assert item.base.bootrom_device.ctrl_count == 0


@pytest.mark.parametrize(
    ("field_name", "replacement", "match"),
    [
        ("schema", "wrong", "schema mismatch"),
        ("endpoint_url", "http://counter.test/v1/nano3/acquisition-checkpoints", "HTTPS"),
        (
            "endpoint_url",
            "https://localhost/v1/nano3/acquisition-checkpoints",
            "local or unspecified",
        ),
        ("tls_server_spki_sha256", "0" * 64, "nonzero SHA-256"),
        ("controller_tls_client_spki_sha256", "0" * 64, "nonzero SHA-256"),
        ("authority_public_key", b"x" * 31, "exactly 32"),
        ("controller_public_key", b"x" * 32, "key ID differs"),
    ],
)
def test_invalid_monotonic_authority_profile_refuses(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    field_name: str,
    replacement: object,
    match: str,
) -> None:
    item = _case(tmp_path, monkeypatch)
    authority = replace(item.profile.monotonic_authority, **{field_name: replacement})
    changed = replace(item.profile, monotonic_authority=authority)

    with pytest.raises(deployment.Nano3FixtureK230DeploymentProfileError, match=match):
        deployment.canonical_nano3_fixture_k230_controller_deployment_profile_bytes(
            changed,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
        )


def test_wrong_signer_tampered_record_signature_and_expected_profile_refuse(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    wrong = Ed25519PrivateKey.generate()
    with pytest.raises(
        deployment.Nano3FixtureK230DeploymentProfileError,
        match="self-verification",
    ):
        deployment.build_nano3_fixture_k230_controller_deployment_envelope(
            profile=item.profile,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            signer=wrong.sign,
        )

    envelope = _build(item)
    cases = (
        (envelope.record_bytes + b" ", envelope.signature, item.profile),
        (envelope.record_bytes, wrong.sign(envelope.record_bytes), item.profile),
        (
            envelope.record_bytes,
            envelope.signature,
            replace(item.profile, controller_image_sha256="9" * 64),
        ),
    )
    for record_bytes, signature, expected in cases:
        with pytest.raises(deployment.Nano3FixtureK230DeploymentProfileError):
            deployment.verify_nano3_fixture_k230_controller_deployment_envelope(
                record_bytes=record_bytes,
                signature=signature,
                expected_profile=expected,
                endpoint_profile=item.base.agent.endpoint_profile,
                acquisition_profile=item.base.profile,
            )


def test_signer_failure_and_invalid_signature_shape_fail_closed(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)

    def fail(_value: bytes) -> bytes:
        raise RuntimeError("synthetic HSM outage")

    with pytest.raises(
        deployment.Nano3FixtureK230DeploymentProfileError,
        match="HSM outage",
    ):
        deployment.build_nano3_fixture_k230_controller_deployment_envelope(
            profile=item.profile,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            signer=fail,
        )
    with pytest.raises(
        deployment.Nano3FixtureK230DeploymentProfileError,
        match="exactly 64",
    ):
        deployment.build_nano3_fixture_k230_controller_deployment_envelope(
            profile=item.profile,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            signer=lambda _value: b"short",
        )
