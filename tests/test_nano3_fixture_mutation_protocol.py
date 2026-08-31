from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import json
from dataclasses import replace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from dcent_toolbox.core import nano3_fixture_mutation_protocol as protocol


def _raw_public_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _profile():
    fixture_private_key = Ed25519PrivateKey.generate()
    requester_private_key = Ed25519PrivateKey.generate()
    fixture_public_key = _raw_public_key(fixture_private_key)
    requester_public_key = _raw_public_key(requester_private_key)
    profile = protocol.Nano3FixtureMutationEndpointProfile(
        endpoint_url="https://fixture-17.production.dcent.test:9443/v1/nano3/mutations",
        fixture_asset_id="fixture-dcent-0017",
        fixture_key_id="ed25519-sha256:"
        + hashlib.sha256(fixture_public_key).hexdigest(),
        fixture_public_key=fixture_public_key,
        tls_server_spki_sha256="2" * 64,
        controller_firmware_sha256="3" * 64,
        requester_key_id="ed25519-sha256:"
        + hashlib.sha256(requester_public_key).hexdigest(),
        requester_public_key=requester_public_key,
    )
    return profile, fixture_private_key, requester_private_key


def _request_mapping(profile):
    artifacts = []
    for index, role in enumerate(protocol.NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES, 1):
        size = 1000 + index
        if role == "fixture-erase-boundary-signature":
            size = 64
        if role == "fixture-erase-boundary-observer-public-key":
            size = 32
        artifacts.append(
            {
                "media_type": protocol.NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES[
                    role
                ],
                "role": role,
                "sha256": f"{index:x}" * 64,
                "size_bytes": size,
            }
        )
    return {
        "schema": protocol.NANO3_FIXTURE_MUTATION_REQUEST_SCHEMA,
        "mode": protocol.NANO3_FIXTURE_MUTATION_MODE,
        "content_source": protocol.NANO3_FIXTURE_MUTATION_CONTENT_SOURCE,
        "request_id": "2e36ed8a-e72d-4a7a-a2d4-71153a528287",
        "profile_sha256": protocol.nano3_fixture_mutation_profile_sha256(profile),
        "fixture": {
            "asset_id": profile.fixture_asset_id,
            "fixture_key_id": profile.fixture_key_id,
            "controller_firmware_sha256": profile.controller_firmware_sha256,
        },
        "session": {
            "session_id": "ed8afb2d-44f4-4f37-8072-52bbd8df018e",
            "host_challenge": "8" * 64,
        },
        "authorization": {
            "permit_operation_nonce": "9" * 64,
            "global_consumption_receipt_sha256": "a" * 64,
            "fixture_erase_boundary_sha256": "4" * 64,
            "expected_fixture_counter": 42,
        },
        "artifacts": artifacts,
        "write_plan": {
            "execution_profile": protocol.NANO3_FIXTURE_MUTATION_EXECUTION_PROFILE,
            "persistent_data": "preserve",
            "preserved_ranges": [
                {"name": name, "offset": offset, "size_bytes": size}
                for name, offset, size in protocol.NANO3_FIXTURE_MUTATION_PRESERVED_RANGES
            ],
            "steps": [
                {
                    "slot": "rootfs_2",
                    "offset": 0x02C00000,
                    "size_bytes": 0x01800000,
                    "candidate_offset": 0x00000000,
                    "payload_sha256": "c" * 64,
                },
                {
                    "slot": "rootfs_1",
                    "offset": 0x01400000,
                    "size_bytes": 0x01800000,
                    "candidate_offset": 0x01800000,
                    "payload_sha256": "d" * 64,
                },
            ],
        },
        "validity": {"issued_at_utc": 1000, "expires_at_utc": 1020},
        "requester": {
            "algorithm": "ed25519",
            "requester_key_id": profile.requester_key_id,
            "detached": True,
        },
    }


def _request(profile, requester_private_key, changes=None):
    mapping = _request_mapping(profile)
    if changes is not None:
        changes(mapping)
    raw = protocol.canonical_nano3_fixture_mutation_request_bytes(mapping)
    return mapping, raw, requester_private_key.sign(raw)


def _response_mapping(profile, request_raw, request, **changes):
    mapping = {
        "schema": protocol.NANO3_FIXTURE_MUTATION_RESPONSE_SCHEMA,
        "mode": protocol.NANO3_FIXTURE_MUTATION_MODE,
        "response_id": "83accac0-aec7-44e4-a5ae-410235296ff4",
        "request_id": request.request_id,
        "request_sha256": hashlib.sha256(request_raw).hexdigest(),
        "profile_sha256": request.profile_sha256,
        "fixture": {
            "asset_id": profile.fixture_asset_id,
            "fixture_key_id": profile.fixture_key_id,
            "controller_firmware_sha256": profile.controller_firmware_sha256,
            "previous_fixture_counter": request.expected_fixture_counter,
            "fixture_counter": request.expected_fixture_counter + 1,
        },
        "session": {
            "session_id": request.session_id,
            "host_challenge": request.host_challenge,
        },
        "outcome": "completed",
        "mutation_latch_crossed": True,
        "stages": list(protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES),
        "readback_sha256": [
            {"slot": step.slot, "sha256": step.payload_sha256}
            for step in request.write_steps
        ],
        "issued_at_utc": 1006,
        "signer": {
            "algorithm": "ed25519",
            "fixture_key_id": profile.fixture_key_id,
            "detached": True,
        },
    }
    for key, value in changes.items():
        mapping[key] = value
    return mapping


def _verified_request():
    profile, fixture_private_key, requester_private_key = _profile()
    _mapping, request_raw, request_signature = _request(
        profile, requester_private_key
    )
    request = protocol.verify_nano3_fixture_mutation_request(
        record_bytes=request_raw,
        signature=request_signature,
        profile=profile,
        verification_time_utc=1005,
    )
    return (
        profile,
        fixture_private_key,
        requester_private_key,
        request_raw,
        request_signature,
        request,
    )


def _response_bytes(profile, fixture_private_key, request_raw, request, **changes):
    mapping = _response_mapping(profile, request_raw, request, **changes)
    raw = protocol.canonical_nano3_fixture_mutation_response_bytes(mapping)
    return mapping, raw, fixture_private_key.sign(raw)


def test_completed_submission_binds_fixture_tls_request_and_readbacks():
    (
        profile,
        fixture_private_key,
        _requester_private_key,
        request_raw,
        request_signature,
        request,
    ) = _verified_request()
    _mapping, response_raw, response_signature = _response_bytes(
        profile, fixture_private_key, request_raw, request
    )
    calls = []

    def transport(endpoint, record, signature, timeout):
        calls.append((endpoint, record, signature, timeout))
        return protocol.Nano3FixtureMutationWireResponse(
            record_bytes=response_raw,
            signature=response_signature,
            peer_tls_spki_sha256=profile.tls_server_spki_sha256,
        )

    result = protocol.submit_nano3_fixture_mutation(
        record_bytes=request_raw,
        signature=request_signature,
        profile=profile,
        verification_time_utc=1007,
        transport=transport,
    )

    assert result.response.outcome == "completed"
    assert result.response.readback_sha256 == (
        ("rootfs_2", "c" * 64),
        ("rootfs_1", "d" * 64),
    )
    assert result.request_sha256 == hashlib.sha256(request_raw).hexdigest()
    assert result.physical_fixture_proven is False
    assert result.independent_usb_custody_proven is False
    assert result.authorizes_host_device_contact is False
    assert result.authorizes_host_erase is False
    assert result.authorizes_host_mutation is False
    assert result.host_usb_transport is None
    assert calls == [
        (
            profile.endpoint_url,
            request_raw,
            request_signature,
            protocol.NANO3_FIXTURE_MUTATION_TRANSPORT_TIMEOUT_S,
        )
    ]


def test_typed_request_builder_round_trips_to_the_exact_canonical_record():
    profile, _fixture_private_key, _requester_private_key = _profile()
    mapping = _request_mapping(profile)
    expected = protocol.canonical_nano3_fixture_mutation_request_bytes(mapping)
    parsed = protocol.parse_nano3_fixture_mutation_request(expected)

    built = protocol.build_nano3_fixture_mutation_request(
        profile=profile,
        request_id=parsed.request_id,
        session_id=parsed.session_id,
        host_challenge=parsed.host_challenge,
        permit_operation_nonce=parsed.permit_operation_nonce,
        global_consumption_receipt_sha256=(
            parsed.global_consumption_receipt_sha256
        ),
        fixture_erase_boundary_sha256=parsed.fixture_erase_boundary_sha256,
        expected_fixture_counter=parsed.expected_fixture_counter,
        artifacts=parsed.artifacts,
        write_steps=parsed.write_steps,
        issued_at_utc=parsed.issued_at_utc,
        expires_at_utc=parsed.expires_at_utc,
    )

    assert built == expected


@pytest.mark.parametrize(
    "endpoint",
    (
        "http://fixture.example/v1/nano3/mutations",
        "https://localhost/v1/nano3/mutations",
        "https://127.0.0.1/v1/nano3/mutations",
        "https://[::1]/v1/nano3/mutations",
        "https://user:pass@fixture.example/v1/nano3/mutations",
        "https://fixture.example/v1/nano3/mutations?override=1",
        "https://fixture.example/v1/nano3/mutations#fragment",
        "https://fixture.example/v1/wrong",
    ),
)
def test_endpoint_profile_rejects_host_local_or_ambiguous_routes(endpoint):
    profile, _fixture_private_key, _requester_private_key = _profile()
    with pytest.raises(protocol.Nano3FixtureMutationProtocolError):
        protocol.nano3_fixture_mutation_profile_sha256(
            replace(profile, endpoint_url=endpoint)
        )


def test_request_rejects_wrong_detached_signature():
    profile, _fixture_private_key, requester_private_key = _profile()
    _mapping, raw, _signature = _request(profile, requester_private_key)
    wrong_signature = Ed25519PrivateKey.generate().sign(raw)

    with pytest.raises(
        protocol.Nano3FixtureMutationProtocolError,
        match="requester signature is invalid",
    ):
        protocol.verify_nano3_fixture_mutation_request(
            record_bytes=raw,
            signature=wrong_signature,
            profile=profile,
            verification_time_utc=1005,
        )


def test_request_rejects_expiry_before_transport():
    profile, _fixture_private_key, requester_private_key = _profile()
    _mapping, raw, signature = _request(profile, requester_private_key)
    calls = []

    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match="expired"):
        protocol.submit_nano3_fixture_mutation(
            record_bytes=raw,
            signature=signature,
            profile=profile,
            verification_time_utc=1020,
            transport=lambda *_args: calls.append(True),
        )

    assert calls == []


def test_request_rejects_noncanonical_json():
    profile, _fixture_private_key, requester_private_key = _profile()
    mapping = _request_mapping(profile)
    raw = json.dumps(mapping, sort_keys=True, indent=2).encode("ascii")
    signature = requester_private_key.sign(raw)

    with pytest.raises(
        protocol.Nano3FixtureMutationProtocolError, match="not canonical"
    ):
        protocol.verify_nano3_fixture_mutation_request(
            record_bytes=raw,
            signature=signature,
            profile=profile,
            verification_time_utc=1005,
        )


def test_request_rejects_duplicate_json_keys():
    raw = b'{"schema":"a","schema":"b"}\n'
    with pytest.raises(
        protocol.Nano3FixtureMutationProtocolError, match="repeats JSON key"
    ):
        protocol.parse_nano3_fixture_mutation_request(raw)


@pytest.mark.parametrize(
    "mutation, message",
    (
        (
            lambda root: root["artifacts"].reverse(),
            "exact role order",
        ),
        (
            lambda root: root["artifacts"].__setitem__(
                2, copy.deepcopy(root["artifacts"][1])
            ),
            "exact role order",
        ),
        (
            lambda root: root["write_plan"].__setitem__(
                "persistent_data", "erase"
            ),
            "preserve persistent data",
        ),
        (
            lambda root: root["write_plan"]["steps"].reverse(),
            "recovery B then active A",
        ),
    ),
)
def test_request_rejects_incomplete_or_unsafe_execution_contract(
    mutation, message
):
    profile, _fixture_private_key, requester_private_key = _profile()
    _mapping, raw, signature = _request(
        profile, requester_private_key, changes=mutation
    )
    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match=message):
        protocol.verify_nano3_fixture_mutation_request(
            record_bytes=raw,
            signature=signature,
            profile=profile,
            verification_time_utc=1005,
        )


def test_request_rejects_endpoint_profile_swap():
    profile, _fixture_private_key, requester_private_key = _profile()
    _mapping, raw, signature = _request(profile, requester_private_key)
    different_profile = replace(
        profile,
        endpoint_url="https://fixture-18.production.dcent.test:9443/v1/nano3/mutations",
    )
    with pytest.raises(
        protocol.Nano3FixtureMutationProtocolError, match="exact endpoint profile"
    ):
        protocol.verify_nano3_fixture_mutation_request(
            record_bytes=raw,
            signature=signature,
            profile=different_profile,
            verification_time_utc=1005,
        )


@pytest.mark.parametrize(
    "mutation, message",
    (
        (
            lambda root: root.__setitem__("content_source", "host-filesystem"),
            "fixture-owned content store",
        ),
        (
            lambda root: root["authorization"].__setitem__(
                "expected_fixture_counter", 0x7FFF_FFFF_FFFF_FFFF
            ),
            "cannot advance",
        ),
    ),
)
def test_request_rejects_host_content_source_or_exhausted_counter(
    mutation, message
):
    profile, _fixture_private_key, requester_private_key = _profile()
    _mapping, raw, signature = _request(
        profile, requester_private_key, changes=mutation
    )
    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match=message):
        protocol.verify_nano3_fixture_mutation_request(
            record_bytes=raw,
            signature=signature,
            profile=profile,
            verification_time_utc=1005,
        )


def test_endpoint_profile_key_ids_must_hash_the_exact_public_keys():
    profile, _fixture_private_key, _requester_private_key = _profile()
    with pytest.raises(
        protocol.Nano3FixtureMutationProtocolError, match="exact Ed25519 public key"
    ):
        protocol.nano3_fixture_mutation_profile_sha256(
            replace(profile, fixture_key_id="ed25519-sha256:" + "e" * 64)
        )
    with pytest.raises(
        protocol.Nano3FixtureMutationProtocolError, match="exact Ed25519 public key"
    ):
        protocol.nano3_fixture_mutation_profile_sha256(
            replace(profile, requester_key_id="ed25519-sha256:" + "e" * 64)
        )


def test_request_boundary_digest_must_equal_staged_boundary_record():
    profile, _fixture_private_key, requester_private_key = _profile()

    def mutate(root):
        root["authorization"]["fixture_erase_boundary_sha256"] = "e" * 64

    _mapping, raw, signature = _request(
        profile, requester_private_key, changes=mutate
    )
    with pytest.raises(
        protocol.Nano3FixtureMutationProtocolError, match="staged artifact"
    ):
        protocol.verify_nano3_fixture_mutation_request(
            record_bytes=raw,
            signature=signature,
            profile=profile,
            verification_time_utc=1005,
        )


def test_equal_ab_payload_digests_are_valid_for_identical_slot_images():
    profile, _fixture_private_key, requester_private_key = _profile()

    def mutate(root):
        root["write_plan"]["steps"][1]["payload_sha256"] = "c" * 64

    _mapping, raw, signature = _request(
        profile, requester_private_key, changes=mutate
    )
    result = protocol.verify_nano3_fixture_mutation_request(
        record_bytes=raw,
        signature=signature,
        profile=profile,
        verification_time_utc=1005,
    )
    assert result.write_steps[0].payload_sha256 == result.write_steps[1].payload_sha256


def test_transport_tls_pin_mismatch_rejects_before_response_parsing():
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        request_raw,
        request_signature,
        _request,
    ) = _verified_request()

    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match="TLS peer SPKI"):
        protocol.submit_nano3_fixture_mutation(
            record_bytes=request_raw,
            signature=request_signature,
            profile=profile,
            verification_time_utc=1007,
            transport=lambda *_args: protocol.Nano3FixtureMutationWireResponse(
                record_bytes=b"not parsed",
                signature=b"x" * 64,
                peer_tls_spki_sha256="f" * 64,
            ),
        )


def test_response_rejects_wrong_fixture_signature():
    (
        profile,
        fixture_private_key,
        _requester_private_key,
        request_raw,
        _request_signature,
        request,
    ) = _verified_request()
    _mapping, response_raw, _response_signature = _response_bytes(
        profile, fixture_private_key, request_raw, request
    )

    with pytest.raises(
        protocol.Nano3FixtureMutationProtocolError,
        match="response signature is invalid",
    ):
        protocol.verify_nano3_fixture_mutation_response(
            record_bytes=response_raw,
            signature=Ed25519PrivateKey.generate().sign(response_raw),
            request=request,
            request_sha256=hashlib.sha256(request_raw).hexdigest(),
            profile=profile,
            verification_time_utc=1007,
        )


@pytest.mark.parametrize(
    "changes, message",
    (
        ({"request_sha256": "e" * 64}, "exactly bind"),
        ({"profile_sha256": "e" * 64}, "exactly bind"),
        ({"request_id": "3dc0f90b-6cc3-4898-8b3a-d6ee2f1bc6db"}, "exactly bind"),
        (
            {
                "session": {
                    "session_id": "968ec7ca-d739-410a-b915-70791b20ed20",
                    "host_challenge": "8" * 64,
                }
            },
            "exactly bind",
        ),
    ),
)
def test_response_rejects_request_or_session_splice(changes, message):
    (
        profile,
        fixture_private_key,
        _requester_private_key,
        request_raw,
        _request_signature,
        request,
    ) = _verified_request()
    _mapping, response_raw, response_signature = _response_bytes(
        profile, fixture_private_key, request_raw, request, **changes
    )
    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match=message):
        protocol.verify_nano3_fixture_mutation_response(
            record_bytes=response_raw,
            signature=response_signature,
            request=request,
            request_sha256=hashlib.sha256(request_raw).hexdigest(),
            profile=profile,
            verification_time_utc=1007,
        )


def test_completed_response_requires_exact_full_stage_order():
    (
        profile,
        fixture_private_key,
        _requester_private_key,
        request_raw,
        _request_signature,
        request,
    ) = _verified_request()
    stages = list(protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[:-1])
    _mapping, response_raw, response_signature = _response_bytes(
        profile, fixture_private_key, request_raw, request, stages=stages
    )
    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match="full executor"):
        protocol.verify_nano3_fixture_mutation_response(
            record_bytes=response_raw,
            signature=response_signature,
            request=request,
            request_sha256=hashlib.sha256(request_raw).hexdigest(),
            profile=profile,
            verification_time_utc=1007,
        )


def test_completed_response_rejects_readback_not_in_signed_plan():
    (
        profile,
        fixture_private_key,
        _requester_private_key,
        request_raw,
        _request_signature,
        request,
    ) = _verified_request()
    readbacks = [
        {"slot": "rootfs_2", "sha256": "e" * 64},
        {"slot": "rootfs_1", "sha256": "d" * 64},
    ]
    _mapping, response_raw, response_signature = _response_bytes(
        profile,
        fixture_private_key,
        request_raw,
        request,
        readback_sha256=readbacks,
    )
    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match="signed write plan"):
        protocol.verify_nano3_fixture_mutation_response(
            record_bytes=response_raw,
            signature=response_signature,
            request=request,
            request_sha256=hashlib.sha256(request_raw).hexdigest(),
            profile=profile,
            verification_time_utc=1007,
        )


def test_pre_usb_refusal_cannot_claim_usb_latch_or_readback():
    (
        profile,
        fixture_private_key,
        _requester_private_key,
        request_raw,
        _request_signature,
        request,
    ) = _verified_request()
    _mapping, response_raw, _response_signature = _response_bytes(
        profile,
        fixture_private_key,
        request_raw,
        request,
        outcome="refused-before-usb",
        mutation_latch_crossed=False,
        stages=list(protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[:2]),
        readback_sha256=[],
    )
    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match="before-USB"):
        protocol.parse_nano3_fixture_mutation_response(response_raw)


def test_uncertain_outcome_requires_crossed_latch():
    (
        profile,
        fixture_private_key,
        _requester_private_key,
        request_raw,
        _request_signature,
        request,
    ) = _verified_request()
    _mapping, response_raw, _response_signature = _response_bytes(
        profile,
        fixture_private_key,
        request_raw,
        request,
        outcome="uncertain-after-mutation-latch",
        mutation_latch_crossed=False,
        stages=list(protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[:6]),
        readback_sha256=[],
    )
    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match="crossed mutation latch"):
        protocol.parse_nano3_fixture_mutation_response(response_raw)


def test_uncertain_response_accepts_only_verified_recovery_readback_prefix():
    (
        profile,
        fixture_private_key,
        _requester_private_key,
        request_raw,
        _request_signature,
        request,
    ) = _verified_request()
    stages = list(protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[:10])
    readbacks = [{"slot": "rootfs_2", "sha256": "c" * 64}]
    _mapping, response_raw, response_signature = _response_bytes(
        profile,
        fixture_private_key,
        request_raw,
        request,
        outcome="uncertain-after-mutation-latch",
        mutation_latch_crossed=True,
        stages=stages,
        readback_sha256=readbacks,
    )
    response = protocol.verify_nano3_fixture_mutation_response(
        record_bytes=response_raw,
        signature=response_signature,
        request=request,
        request_sha256=hashlib.sha256(request_raw).hexdigest(),
        profile=profile,
        verification_time_utc=1007,
    )
    assert response.readback_sha256 == (("rootfs_2", "c" * 64),)


def test_response_requires_adjacent_fixture_counter():
    (
        profile,
        fixture_private_key,
        _requester_private_key,
        request_raw,
        _request_signature,
        request,
    ) = _verified_request()
    mapping = _response_mapping(profile, request_raw, request)
    mapping["fixture"]["fixture_counter"] = 44
    response_raw = protocol.canonical_nano3_fixture_mutation_response_bytes(mapping)
    with pytest.raises(protocol.Nano3FixtureMutationProtocolError, match="exactly adjacent"):
        protocol.parse_nano3_fixture_mutation_response(response_raw)


def test_submission_result_cannot_be_constructed_with_positive_host_authority():
    fields = protocol.Nano3FixtureMutationSubmission.__dataclass_fields__
    assert fields["authorizes_host_device_contact"].init is False
    assert fields["authorizes_host_erase"].init is False
    assert fields["authorizes_host_mutation"].init is False
    assert fields["host_usb_transport"].init is False


def _tls_certificate_der():
    private_key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture-17")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(17)
        .not_valid_before(
            datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
        )
        .not_valid_after(
            datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)
        )
        .sign(private_key, algorithm=None)
    )
    return certificate.public_bytes(serialization.Encoding.DER)


def test_tls_spki_pin_hashes_subject_public_key_info_not_whole_certificate():
    certificate_der = _tls_certificate_der()
    certificate = x509.load_der_x509_certificate(certificate_der)
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    assert protocol.nano3_fixture_mutation_tls_spki_sha256(
        certificate_der
    ) == hashlib.sha256(spki).hexdigest()
    assert protocol.nano3_fixture_mutation_tls_spki_sha256(
        certificate_der
    ) != hashlib.sha256(certificate_der).hexdigest()


def test_https_transport_requires_absolute_regular_tls_material(tmp_path):
    with pytest.raises(
        protocol.Nano3FixtureMutationProtocolError, match="absolute regular"
    ):
        protocol.build_nano3_fixture_mutation_https_transport(
            ca_bundle_path=tmp_path / "missing-ca.pem",
            client_certificate_path=tmp_path / "missing-client.pem",
            client_private_key_path=tmp_path / "missing-client.key",
        )


def test_https_transport_is_mtls_no_redirect_bounded_and_peer_pinned(
    tmp_path, monkeypatch
):
    certificate_der = _tls_certificate_der()
    peer_spki = protocol.nano3_fixture_mutation_tls_spki_sha256(certificate_der)
    base_profile, fixture_private_key, requester_private_key = _profile()
    profile = replace(base_profile, tls_server_spki_sha256=peer_spki)
    _mapping, request_raw, request_signature = _request(
        profile, requester_private_key
    )
    request = protocol.verify_nano3_fixture_mutation_request(
        record_bytes=request_raw,
        signature=request_signature,
        profile=profile,
        verification_time_utc=1005,
    )
    _response_mapping_value, response_raw, response_signature = _response_bytes(
        profile, fixture_private_key, request_raw, request
    )

    ca = tmp_path / "fixture-ca.pem"
    client_certificate = tmp_path / "client.pem"
    client_private_key = tmp_path / "client.key"
    for path in (ca, client_certificate, client_private_key):
        path.write_bytes(b"synthetic mTLS fixture")
    client_private_key.chmod(0o600)

    context_calls = []

    class FakeContext:
        minimum_version = None

        def load_cert_chain(self, **kwargs):
            context_calls.append(kwargs)

    monkeypatch.setattr(
        protocol.ssl,
        "create_default_context",
        lambda **kwargs: context_calls.append(kwargs) or FakeContext(),
    )

    class FakeSslObject:
        def getpeercert(self, *, binary_form):
            assert binary_form is True
            return certificate_der

    class FakeNetworkStream:
        def get_extra_info(self, name):
            assert name == "ssl_object"
            return FakeSslObject()

    class FakeResponse:
        status_code = 200
        headers = {
            "Content-Type": protocol.NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE,
            "Content-Encoding": "identity",
            protocol.NANO3_FIXTURE_MUTATION_RESPONSE_SIGNATURE_HEADER: (
                base64.b64encode(response_signature).decode("ascii")
            ),
        }
        extensions = {"network_stream": FakeNetworkStream()}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def iter_raw(self):
            midpoint = len(response_raw) // 2
            yield response_raw[:midpoint]
            yield response_raw[midpoint:]

    client_calls = []

    class FakeClient:
        def __init__(self, **kwargs):
            client_calls.append(("init", kwargs))

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def stream(self, method, endpoint, **kwargs):
            client_calls.append(("stream", method, endpoint, kwargs))
            return FakeResponse()

    monkeypatch.setattr(protocol.httpx, "Client", FakeClient)
    transport = protocol.build_nano3_fixture_mutation_https_transport(
        ca_bundle_path=ca.resolve(),
        client_certificate_path=client_certificate.resolve(),
        client_private_key_path=client_private_key.resolve(),
    )
    result = protocol.submit_nano3_fixture_mutation(
        record_bytes=request_raw,
        signature=request_signature,
        profile=profile,
        verification_time_utc=1007,
        transport=transport,
    )

    assert result.response.outcome == "completed"
    assert context_calls[0]["purpose"] == protocol.ssl.Purpose.SERVER_AUTH
    assert context_calls[0]["cafile"] == str(ca.resolve())
    assert context_calls[1] == {
        "certfile": str(client_certificate.resolve()),
        "keyfile": str(client_private_key.resolve()),
    }
    init = client_calls[0][1]
    assert init["follow_redirects"] is False
    assert init["trust_env"] is False
    assert init["verify"].minimum_version == protocol.ssl.TLSVersion.TLSv1_3
    stream = client_calls[1]
    assert stream[1:3] == ("POST", profile.endpoint_url)
    assert stream[3]["content"] == request_raw
    assert (
        stream[3]["headers"][protocol.NANO3_FIXTURE_MUTATION_REQUEST_SIGNATURE_HEADER]
        == base64.b64encode(request_signature).decode("ascii")
    )
