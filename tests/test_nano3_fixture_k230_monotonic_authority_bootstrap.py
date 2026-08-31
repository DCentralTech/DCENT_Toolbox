# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import base64
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_bootstrap as bootstrap


_DEPLOYMENT_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_deployment_profile.py"))
)
_deployment_case = _DEPLOYMENT_TEST["_case"]
_build_controller = _DEPLOYMENT_TEST["_build"]

_PACKAGE_ID = "00000000-0000-4000-8000-000000000801"
_PACKAGE_REVISION = 2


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


def _raw_public_key(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _case(tmp_path, monkeypatch: pytest.MonkeyPatch):
    item = _deployment_case(tmp_path, monkeypatch)
    controller = _build_controller(item)
    value = bootstrap.build_nano3_fixture_k230_monotonic_authority_bootstrap(
        package_deployment_id=_PACKAGE_ID,
        package_deployment_revision=_PACKAGE_REVISION,
        controller_deployment=controller,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.deployment_private.sign,
    )
    envelope_bytes = (
        bootstrap.canonical_nano3_fixture_k230_monotonic_authority_bootstrap_envelope_bytes(value)
    )
    return item, controller, value, envelope_bytes


def _verify(item, value, *, record=None, signature=None, package_id=_PACKAGE_ID, revision=2):
    return bootstrap.verify_nano3_fixture_k230_monotonic_authority_bootstrap(
        record_bytes=value.record_bytes if record is None else record,
        signature=value.signature if signature is None else signature,
        pinned_deployment_authority_public_key=item.profile.deployment_authority_public_key,
        expected_package_deployment_id=package_id,
        expected_package_deployment_revision=revision,
    )


def _resign(item, mapping: dict[str, object]):
    raw = _canonical(mapping)
    return raw, item.deployment_private.sign(raw)


def test_bootstrap_roundtrip_reconstructs_every_profile_from_one_external_pin(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, controller, value, envelope_bytes = _case(tmp_path, monkeypatch)
    verified = _verify(item, value)
    parsed = bootstrap.parse_nano3_fixture_k230_monotonic_authority_bootstrap_envelope(
        envelope_bytes=envelope_bytes,
        pinned_deployment_authority_public_key=item.profile.deployment_authority_public_key,
        expected_package_deployment_id=_PACKAGE_ID,
        expected_package_deployment_revision=_PACKAGE_REVISION,
    )

    assert verified == value
    assert parsed == value
    assert parsed.controller_deployment == controller
    assert parsed.endpoint_profile == item.base.agent.endpoint_profile
    assert parsed.acquisition_profile == item.base.profile
    assert parsed.signature_verified is True
    assert parsed.profiles_reconstructed is True
    assert parsed.deployed_authority_proven is False
    assert parsed.protected_hardware_proven is False
    assert parsed.authorizes_device_contact is False
    assert parsed.authorizes_mutation is False
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


def test_bootstrap_proof_claims_are_constructor_inaccessible(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _controller, value, _envelope = _case(tmp_path, monkeypatch)
    guarded = {
        item.name: item
        for item in fields(value)
        if item.name.endswith("_proven") or item.name.startswith("authorizes_")
    }

    assert guarded
    assert all(not item.init for item in guarded.values())
    assert all(getattr(value, name) is False for name in guarded)


def test_wrong_external_pin_signature_and_embedded_key_refuse(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, value, _envelope = _case(tmp_path, monkeypatch)
    wrong = Ed25519PrivateKey.generate()
    with pytest.raises(
        bootstrap.Nano3FixtureK230MonotonicAuthorityBootstrapError,
        match="deployment signature is invalid",
    ):
        bootstrap.verify_nano3_fixture_k230_monotonic_authority_bootstrap(
            record_bytes=value.record_bytes,
            signature=value.signature,
            pinned_deployment_authority_public_key=_raw_public_key(wrong),
        )

    mapping = json.loads(value.record_bytes)
    mapping["trust"]["deployment_authority_public_key_base64"] = base64.b64encode(
        _raw_public_key(wrong)
    ).decode("ascii")
    raw, signature = _resign(item, mapping)
    with pytest.raises(
        bootstrap.Nano3FixtureK230MonotonicAuthorityBootstrapError,
        match="embedded deployment key differs",
    ):
        _verify(item, value, record=raw, signature=signature)


@pytest.mark.parametrize(
    ("field", "replacement", "match"),
    [
        ("deployment_id", "00000000-0000-4000-8000-000000000802", "ID differs"),
        ("deployment_revision", 3, "revision differs"),
    ],
)
def test_expected_package_identity_is_mandatory(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    replacement: object,
    match: str,
) -> None:
    item, _controller, value, _envelope = _case(tmp_path, monkeypatch)
    mapping = json.loads(value.record_bytes)
    mapping["package"][field] = replacement
    raw, signature = _resign(item, mapping)

    with pytest.raises(bootstrap.Nano3FixtureK230MonotonicAuthorityBootstrapError, match=match):
        _verify(item, value, record=raw, signature=signature)


@pytest.mark.parametrize(
    ("mutation", "match"),
    [
        ("claim", "runtime claims"),
        ("endpoint-extra", "unknown or missing"),
        ("usb-type", "bounded integer"),
        ("fixture-spki", "fixture key ID does not name"),
        ("controller-signature", "deployment authority signature is invalid"),
        ("controller-requirement", "requirements are not exact true"),
    ],
)
def test_even_outer_signed_splices_and_weakened_inner_contracts_refuse(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
    match: str,
) -> None:
    item, _controller, value, _envelope = _case(tmp_path, monkeypatch)
    mapping = json.loads(value.record_bytes)
    if mutation == "claim":
        mapping["claims"]["authorizes_mutation"] = True
    elif mutation == "endpoint-extra":
        mapping["endpoint_profile"]["extra"] = "forbidden"
    elif mutation == "usb-type":
        mapping["acquisition_profile"]["usb"]["bus"] = "1"
    elif mutation == "fixture-spki":
        wrong_fixture = _raw_public_key(Ed25519PrivateKey.generate())
        mapping["trust"]["fixture_public_key_base64"] = base64.b64encode(wrong_fixture).decode(
            "ascii"
        )
    elif mutation == "controller-signature":
        mapping["controller_deployment"]["signature_base64"] = base64.b64encode(b"x" * 64).decode(
            "ascii"
        )
    elif mutation == "controller-requirement":
        inner = json.loads(base64.b64decode(mapping["controller_deployment"]["record_base64"]))
        inner["requirements"]["verified_boot"] = False
        inner_raw = _canonical(inner)
        mapping["controller_deployment"]["record_base64"] = base64.b64encode(inner_raw).decode(
            "ascii"
        )
        mapping["controller_deployment"]["signature_base64"] = base64.b64encode(
            item.deployment_private.sign(inner_raw)
        ).decode("ascii")
    raw, signature = _resign(item, mapping)

    with pytest.raises(bootstrap.Nano3FixtureK230MonotonicAuthorityBootstrapError, match=match):
        _verify(item, value, record=raw, signature=signature)


def test_build_refuses_fixture_key_splice_before_signing(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, controller, _value, _envelope = _case(tmp_path, monkeypatch)
    calls = []
    acquisition = replace(
        item.base.profile,
        fixture_public_key=_raw_public_key(Ed25519PrivateKey.generate()),
    )

    with pytest.raises(
        bootstrap.Nano3FixtureK230MonotonicAuthorityBootstrapError,
        match="fixture public identities differ",
    ):
        bootstrap.build_nano3_fixture_k230_monotonic_authority_bootstrap(
            package_deployment_id=_PACKAGE_ID,
            package_deployment_revision=_PACKAGE_REVISION,
            controller_deployment=controller,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=acquisition,
            signer=lambda raw: calls.append(raw),
        )

    assert calls == []
    assert item.base.bootrom_device.ctrl_count == 0


def test_envelope_noncanonical_duplicate_signature_and_unknown_fields_refuse(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, value, envelope = _case(tmp_path, monkeypatch)
    cases = (
        envelope + b" ",
        envelope.replace(b'"schema":', b'"extra":1,"schema":', 1),
        envelope.replace(b'"record_base64":', b'"record_base64":"x","record_base64":', 1),
    )
    for raw in cases:
        with pytest.raises(bootstrap.Nano3FixtureK230MonotonicAuthorityBootstrapError):
            bootstrap.parse_nano3_fixture_k230_monotonic_authority_bootstrap_envelope(
                envelope_bytes=raw,
                pinned_deployment_authority_public_key=(
                    item.profile.deployment_authority_public_key
                ),
            )

    parsed = json.loads(envelope)
    parsed["signature_base64"] = base64.b64encode(b"x" * 64).decode("ascii")
    with pytest.raises(
        bootstrap.Nano3FixtureK230MonotonicAuthorityBootstrapError,
        match="deployment signature is invalid",
    ):
        bootstrap.parse_nano3_fixture_k230_monotonic_authority_bootstrap_envelope(
            envelope_bytes=_canonical(parsed),
            pinned_deployment_authority_public_key=item.profile.deployment_authority_public_key,
        )


def test_public_bootstrap_contains_no_private_material_and_imports_no_runtime_path(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, value, envelope = _case(tmp_path, monkeypatch)
    source = Path(bootstrap.__file__).read_text(encoding="utf-8")

    assert item.profile.deployment_authority_public_key in base64.b64decode(
        json.loads(value.record_bytes)["trust"]["deployment_authority_public_key_base64"]
    )
    assert b"PRIVATE KEY" not in envelope
    assert "dcent_toolbox.cli" not in source
    assert "dcent_toolbox.transport" not in source
    assert "k230_kburn" not in source
    assert "serve_forever" not in source
    assert "authorizes_mutation: bool = field(default=False, init=False)" in source
