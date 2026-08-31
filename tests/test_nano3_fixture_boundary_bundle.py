# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, Mapping

import pytest

from dcent_toolbox.core import nano3_fixture_boundary_bundle as bb
from dcent_toolbox.core import nano3_fixture_erase_boundary as eb
from dcent_toolbox.core import nano3_fixture_mutation_protocol as mp
from dcent_toolbox.core.nano3_fixture_agent import Nano3FixtureHeldSessionFacts


_ERASE_BOUNDARY_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_erase_boundary.py"))
)
_make_boundary_bundle = _ERASE_BOUNDARY_TEST["_make_bundle"]
VERIFY_AT = _ERASE_BOUNDARY_TEST["VERIFY_AT"]


def _sha(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _canonical(value: Mapping[str, object]) -> bytes:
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


def _object(value: bytes) -> Dict[str, object]:
    parsed = json.loads(value)
    assert type(parsed) is dict
    return parsed


@pytest.fixture(scope="module")
def boundary() -> object:
    return _make_boundary_bundle()


def _build_input_bundle(boundary: object) -> bytes:
    return bb.build_nano3_fixture_erase_boundary_input_bundle(
        boundary_expected_bindings=boundary.expected,
        contact_inputs=boundary.contact,
        first_usb_inputs=boundary.first_usb,
        predecessor_checkpoint=boundary.predecessor,
        current_checkpoint=boundary.current,
        future_inputs=boundary.future,
    )


def _adapter_profile(boundary: object) -> bb.Nano3FixtureEraseBoundaryAdapterProfile:
    expected = boundary.expected
    projection = expected.fingerprint.projection
    return bb.Nano3FixtureEraseBoundaryAdapterProfile(
        schema=bb.NANO3_FIXTURE_ERASE_BOUNDARY_ADAPTER_PROFILE_SCHEMA,
        fixture_asset_id=expected.trust_profile.fixture_id,
        controller_firmware_sha256=(expected.trust_profile.controller_firmware_sha256),
        boundary_trust_profile_sha256=(expected.trust_profile.trust_profile_sha256),
        boundary_observer_public_key_sha256=_sha(boundary.observer_public_key),
        target_profile=expected.identity.target_profile,
        fingerprint_profile_revision=projection.profile_revision,
        accepted_stock_revision=projection.accepted_revision,
        hardware_revision=expected.identity.hardware_revision,
        manufacturer=expected.identity.manufacturer,
    )


def _adapter_case(boundary: object) -> SimpleNamespace:
    input_bundle = _build_input_bundle(boundary)
    artifacts: Dict[str, bytes] = {
        "candidate-image": boundary.candidate,
        "rollback-image": boundary.rollback,
        "loader": boundary.loader,
        "fixture-erase-boundary-record": boundary.record,
        "fixture-erase-boundary-signature": boundary.signature,
        "fixture-erase-boundary-observer-public-key": (boundary.observer_public_key),
        "fixture-erase-boundary-input-bundle": input_bundle,
    }
    artifact_bindings = tuple(
        mp.Nano3FixtureMutationArtifact(
            role=role,
            media_type=mp.NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES[role],
            size_bytes=len(artifacts[role]),
            sha256=_sha(artifacts[role]),
        )
        for role in mp.NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES
    )
    write_steps = tuple(
        mp.Nano3FixtureMutationWriteStep(
            slot=item.name,
            offset=item.offset,
            size_bytes=item.size,
            candidate_offset=item.source_offset,
            payload_sha256=item.payload_sha256,
        )
        for item in boundary.expected.plan.writes
    )
    global_reference = next(
        item
        for item in boundary.expected.future_requirements
        if item.role == "global-consumption-receipt"
    )
    expected = boundary.expected
    request = mp.Nano3FixtureMutationRequest(
        request_id="00000000-0000-4000-8000-000000000201",
        profile_sha256="a" * 64,
        fixture_asset_id=expected.trust_profile.fixture_id,
        fixture_key_id="fixture-key-r1",
        controller_firmware_sha256=(expected.trust_profile.controller_firmware_sha256),
        session_id=expected.session.session_id,
        host_challenge=expected.session.host_challenge,
        permit_operation_nonce=expected.session.operation_nonce,
        global_consumption_receipt_sha256=global_reference.record_sha256,
        fixture_erase_boundary_sha256=_sha(boundary.record),
        expected_fixture_counter=expected.counter.current_counter,
        artifacts=artifact_bindings,
        write_steps=write_steps,
        issued_at_utc=VERIFY_AT - 1,
        expires_at_utc=VERIFY_AT + 5,
        requester_key_id="requester-key-r1",
    )
    facts = Nano3FixtureHeldSessionFacts(
        session_id=expected.session.session_id,
        host_challenge=expected.session.host_challenge,
        fixture_asset_id=expected.trust_profile.fixture_id,
        controller_firmware_sha256=(expected.trust_profile.controller_firmware_sha256),
        loader_sha256=_sha(boundary.loader),
        global_consumption_receipt_sha256=global_reference.record_sha256,
        first_usb_observation_sha256=_sha(boundary.first_usb.record_bytes),
        live_fingerprint_sha256=_sha(boundary.live_fingerprint),
    )
    adapter = bb.Nano3FixtureEraseBoundaryAdapter(
        profile=_adapter_profile(boundary),
        clock=lambda: VERIFY_AT,
    )
    return SimpleNamespace(
        adapter=adapter,
        artifacts=artifacts,
        facts=facts,
        input_bundle=input_bundle,
        live_fingerprint=boundary.live_fingerprint,
        request=request,
    )


@pytest.fixture(scope="module")
def adapter_case(boundary: object) -> SimpleNamespace:
    return _adapter_case(boundary)


def test_bundle_round_trip_preserves_every_exact_typed_input(boundary: object) -> None:
    raw = _build_input_bundle(boundary)
    parsed = bb.parse_nano3_fixture_erase_boundary_input_bundle(raw)

    assert parsed.boundary_expected_bindings == boundary.expected
    assert parsed.contact_inputs == boundary.contact
    assert parsed.first_usb_inputs == boundary.first_usb
    assert parsed.predecessor_checkpoint == boundary.predecessor
    assert parsed.current_checkpoint == boundary.current
    assert parsed.future_inputs == boundary.future
    assert not parsed.trusted_time_proven
    assert not parsed.content_provisioning_custody_proven
    assert not parsed.authorizes_device_contact
    assert not parsed.authorizes_mutation


def test_bundle_build_is_deterministic_canonical_and_bounded(boundary: object) -> None:
    first = _build_input_bundle(boundary)
    second = _build_input_bundle(boundary)

    assert first == second
    assert first.endswith(b"\n")
    assert _canonical(_object(first)) == first
    assert len(first) <= bb.NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_MAX_BYTES


@pytest.mark.parametrize(
    "transform",
    [
        lambda value: {**value, "unknown": True},
        lambda value: {key: item for key, item in value.items() if key != "current_checkpoint"},
    ],
)
def test_bundle_parser_rejects_unknown_and_missing_fields(
    boundary: object, transform: object
) -> None:
    value = transform(_object(_build_input_bundle(boundary)))
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="unknown or missing"):
        bb.parse_nano3_fixture_erase_boundary_input_bundle(_canonical(value))


def test_bundle_parser_rejects_duplicate_and_noncanonical_json(boundary: object) -> None:
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="duplicate"):
        bb.parse_nano3_fixture_erase_boundary_input_bundle(b'{"schema":"one","schema":"two"}\n')

    raw = _build_input_bundle(boundary)
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="not canonical"):
        bb.parse_nano3_fixture_erase_boundary_input_bundle(raw[:-1] + b" \n")


def test_bundle_parser_rejects_invalid_base64_and_wrong_primitive_type(
    boundary: object,
) -> None:
    value = _object(_build_input_bundle(boundary))
    contact = value["contact_inputs"]
    assert type(contact) is dict
    contact["record_b64"] = "!"
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="canonical base64"):
        bb.parse_nano3_fixture_erase_boundary_input_bundle(_canonical(value))

    value = _object(_build_input_bundle(boundary))
    expected = value["boundary_expected_bindings"]
    assert type(expected) is dict
    timing = expected["timing"]
    assert type(timing) is dict
    timing["issued_at_utc"] = True
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="exact int"):
        bb.parse_nano3_fixture_erase_boundary_input_bundle(_canonical(value))


def test_bundle_parser_rejects_future_role_order_and_depth(boundary: object) -> None:
    value = _object(_build_input_bundle(boundary))
    future = value["future_inputs"]
    assert type(future) is list
    future[0], future[1] = future[1], future[0]
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="role/order"):
        bb.parse_nano3_fixture_erase_boundary_input_bundle(_canonical(value))

    nested: object = 0
    for _index in range(bb.NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_MAX_DEPTH + 1):
        nested = [nested]
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="JSON depth"):
        bb.parse_nano3_fixture_erase_boundary_input_bundle(_canonical({"nested": nested}))


def test_bundle_parser_converts_json_recursion_and_size_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recursive = b'{"nested":' + b"[" * 2_000 + b"0" + b"]" * 2_000 + b"}"
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="invalid JSON|JSON depth"):
        bb.parse_nano3_fixture_erase_boundary_input_bundle(recursive)

    monkeypatch.setattr(bb, "NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_MAX_BYTES", 8)
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="bounded immutable"):
        bb.parse_nano3_fixture_erase_boundary_input_bundle(b"x" * 9)


def test_bundle_builder_rejects_wrong_future_carrier_and_order(boundary: object) -> None:
    arguments = {
        "boundary_expected_bindings": boundary.expected,
        "contact_inputs": boundary.contact,
        "first_usb_inputs": boundary.first_usb,
        "predecessor_checkpoint": boundary.predecessor,
        "current_checkpoint": boundary.current,
    }
    wrong_type = (object(),) + boundary.future[1:]
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="raw carriers"):
        bb.build_nano3_fixture_erase_boundary_input_bundle(**arguments, future_inputs=wrong_type)

    wrong_order = (boundary.future[1], boundary.future[0]) + boundary.future[2:]
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="role order"):
        bb.build_nano3_fixture_erase_boundary_input_bundle(**arguments, future_inputs=wrong_order)


def test_pinned_adapter_invokes_real_full_verifier_and_remains_non_authorizing(
    adapter_case: SimpleNamespace,
) -> None:
    verification = adapter_case.adapter.verify(
        adapter_case.artifacts,
        adapter_case.request,
        adapter_case.facts,
        adapter_case.live_fingerprint,
    )

    assert type(verification) is eb.Nano3FixtureEraseBoundaryVerification
    assert verification.boundary_sha256 == adapter_case.request.fixture_erase_boundary_sha256
    for name in bb._STRUCTURAL_SUCCESS_FIELDS:
        assert getattr(verification, name) is True
    assert not verification.authorizes_device_contact
    assert not verification.authorizes_erase
    assert not verification.authorizes_mutation
    assert verification.device_contact == "none"
    assert (
        adapter_case.adapter(
            adapter_case.artifacts,
            adapter_case.request,
            adapter_case.facts,
            adapter_case.live_fingerprint,
        )
        is None
    )


@pytest.mark.parametrize(
    ("field_name", "replacement"),
    [
        ("fixture_asset_id", "wrong-fixture"),
        ("controller_firmware_sha256", "b" * 64),
        ("boundary_trust_profile_sha256", "c" * 64),
        ("boundary_observer_public_key_sha256", "d" * 64),
        ("target_profile", "wrong-target"),
        ("fingerprint_profile_revision", "wrong-revision"),
        ("accepted_stock_revision", "wrong-stock"),
        ("hardware_revision", "wrong-hardware"),
        ("manufacturer", "wrong-manufacturer"),
    ],
)
def test_adapter_rejects_every_deployment_profile_pin_mismatch(
    adapter_case: SimpleNamespace,
    boundary: object,
    field_name: str,
    replacement: str,
) -> None:
    profile = replace(adapter_case.adapter.profile, **{field_name: replacement})
    adapter = bb.Nano3FixtureEraseBoundaryAdapter(
        profile=profile,
        clock=lambda: VERIFY_AT,
    )

    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="pinned adapter"):
        adapter.verify(
            adapter_case.artifacts,
            adapter_case.request,
            adapter_case.facts,
            boundary.live_fingerprint,
        )


def test_adapter_rejects_any_staged_byte_not_bound_by_request(
    adapter_case: SimpleNamespace, boundary: object
) -> None:
    artifacts = dict(adapter_case.artifacts)
    artifacts["fixture-erase-boundary-input-bundle"] = (
        artifacts["fixture-erase-boundary-input-bundle"][:-1] + b" "
    )
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="signed request"):
        adapter_case.adapter.verify(
            artifacts,
            adapter_case.request,
            adapter_case.facts,
            boundary.live_fingerprint,
        )


def test_adapter_passes_independent_nested_bindings_to_real_verifier(
    adapter_case: SimpleNamespace, boundary: object
) -> None:
    value = _object(adapter_case.input_bundle)
    contact = value["contact_inputs"]
    assert type(contact) is dict
    contact_expected = contact["expected_bindings"]
    assert type(contact_expected) is dict
    session = contact_expected["session"]
    assert type(session) is dict
    session["campaign_id"] = "wrong-campaign"
    changed_bundle = _canonical(value)

    artifacts = dict(adapter_case.artifacts)
    artifacts["fixture-erase-boundary-input-bundle"] = changed_bundle
    changed_bindings = tuple(
        replace(item, size_bytes=len(changed_bundle), sha256=_sha(changed_bundle))
        if item.role == "fixture-erase-boundary-input-bundle"
        else item
        for item in adapter_case.request.artifacts
    )
    request = replace(adapter_case.request, artifacts=changed_bindings)

    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="complete fixture erase boundary"):
        adapter_case.adapter.verify(
            artifacts,
            request,
            adapter_case.facts,
            boundary.live_fingerprint,
        )


@pytest.mark.parametrize(
    ("request_update", "message"),
    [
        ({"session_id": "00000000-0000-4000-8000-000000000999"}, "session"),
        ({"expected_fixture_counter": 999}, "counter"),
        ({"fixture_erase_boundary_sha256": "e" * 64}, "record"),
        ({"global_consumption_receipt_sha256": "f" * 64}, "global receipt"),
    ],
)
def test_adapter_rejects_request_boundary_join_mismatch(
    adapter_case: SimpleNamespace,
    boundary: object,
    request_update: Mapping[str, object],
    message: str,
) -> None:
    request = replace(adapter_case.request, **request_update)
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match=message):
        adapter_case.adapter.verify(
            adapter_case.artifacts,
            request,
            adapter_case.facts,
            boundary.live_fingerprint,
        )


def test_adapter_rejects_write_plan_and_live_fingerprint_mismatch(
    adapter_case: SimpleNamespace, boundary: object
) -> None:
    first_write = replace(
        adapter_case.request.write_steps[0],
        candidate_offset=adapter_case.request.write_steps[0].candidate_offset + 1,
    )
    request = replace(
        adapter_case.request,
        write_steps=(first_write,) + adapter_case.request.write_steps[1:],
    )
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="write/preserve"):
        adapter_case.adapter.verify(
            adapter_case.artifacts,
            request,
            adapter_case.facts,
            boundary.live_fingerprint,
        )

    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="pinned adapter"):
        adapter_case.adapter.verify(
            adapter_case.artifacts,
            adapter_case.request,
            adapter_case.facts,
            boundary.live_fingerprint + b"tamper",
        )

    spliced_facts = replace(
        adapter_case.facts,
        first_usb_observation_sha256="f" * 64,
    )
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="pinned adapter"):
        adapter_case.adapter.verify(
            adapter_case.artifacts,
            adapter_case.request,
            spliced_facts,
            boundary.live_fingerprint,
        )


def test_adapter_rejects_wrong_verifier_type_omission_and_positive_authority(
    adapter_case: SimpleNamespace,
    boundary: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = adapter_case.adapter.verify(
        adapter_case.artifacts,
        adapter_case.request,
        adapter_case.facts,
        boundary.live_fingerprint,
    )

    monkeypatch.setattr(bb, "verify_nano3_fixture_erase_boundary", lambda **_kwargs: object())
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="wrong result type"):
        adapter_case.adapter.verify(
            adapter_case.artifacts,
            adapter_case.request,
            adapter_case.facts,
            boundary.live_fingerprint,
        )

    omitted = replace(real, release_v6_verified=False)
    monkeypatch.setattr(bb, "verify_nano3_fixture_erase_boundary", lambda **_kwargs: omitted)
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="structural success"):
        adapter_case.adapter.verify(
            adapter_case.artifacts,
            adapter_case.request,
            adapter_case.facts,
            boundary.live_fingerprint,
        )

    object.__setattr__(real, "authorizes_mutation", True)
    monkeypatch.setattr(bb, "verify_nano3_fixture_erase_boundary", lambda **_kwargs: real)
    with pytest.raises(bb.Nano3FixtureBoundaryBundleError, match="positive runtime"):
        adapter_case.adapter.verify(
            adapter_case.artifacts,
            adapter_case.request,
            adapter_case.facts,
            boundary.live_fingerprint,
        )


def test_bundle_and_profile_authority_fields_are_constructor_inaccessible() -> None:
    for value_type in (
        bb.Nano3FixtureEraseBoundaryInputBundle,
        bb.Nano3FixtureEraseBoundaryAdapterProfile,
    ):
        authority_fields = {
            item.name: item
            for item in fields(value_type)
            if item.name.startswith("authorizes_") or item.name.endswith("_proven")
        }
        assert authority_fields
        assert all(not item.init for item in authority_fields.values())
