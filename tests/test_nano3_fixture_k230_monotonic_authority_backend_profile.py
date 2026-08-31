# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
from dataclasses import fields, replace

import pytest

from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_backend_profile as backend,
)


_AUTHORITY_PUBLIC_KEY = b"a" * 32
_GENERATION = "00000000-0000-4000-8000-000000000901"
_NV_NAME = "000b" + "b" * 64
_GM = "001122.fffe.334455"


def _profile() -> backend.Nano3FixtureK230MonotonicAuthorityBackendProfile:
    counter, signer, time_source = (
        backend.nano3_fixture_k230_monotonic_authority_backend_resource_ids(
            yubihsm_serial=12345678,
            yubihsm_signing_key_id=0x1234,
            yubihsm_signing_key_sequence=7,
            tpm2_nv_index=0x01800100,
            tpm2_nv_name_hex=_NV_NAME,
            ptp_domain_number=0,
            ptp_grandmaster_identity=_GM,
        )
    )
    return backend.Nano3FixtureK230MonotonicAuthorityBackendProfile(
        schema=backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROFILE_SCHEMA,
        provider=backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROVIDER,
        authority_id="nano3-authority-1",
        journal_generation_id=_GENERATION,
        counter_resource_id=counter,
        signer_resource_id=signer,
        trusted_time_source_id=time_source,
        authority_public_key=_AUTHORITY_PUBLIC_KEY,
        yubihsm_connector_url=(
            backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_URL
        ),
        yubihsm_python_package_version=(
            backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_PYTHON_VERSION
        ),
        yubihsm_serial=12345678,
        yubihsm_firmware_version=(2, 4, 1),
        yubihsm_device_public_key_spki_sha256="1" * 64,
        yubihsm_authentication_key_id=0x0100,
        yubihsm_auth_private_key_spki_sha256="2" * 64,
        yubihsm_signing_key_id=0x1234,
        yubihsm_signing_key_label="DCENT Nano3 Authority",
        yubihsm_signing_key_domains=1,
        yubihsm_signing_key_sequence=7,
        tpm2_device_path=backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_DEVICE_PATH,
        tpm2_tcti="device:/dev/tpmrm0",
        tpm2_manufacturer=0x49465800,
        tpm2_firmware_version=0x0007000200190000,
        tpm2_properties_fixed_sha256="3" * 64,
        tpm2_nv_index=0x01800100,
        tpm2_nv_name_hex=_NV_NAME,
        tpm2_nv_public_sha256="4" * 64,
        tpm2_nv_auth_value_sha256="5" * 64,
        tpm2_getcap_path="/usr/bin/tpm2_getcap",
        tpm2_getcap_sha256="6" * 64,
        tpm2_nvreadpublic_path="/usr/bin/tpm2_nvreadpublic",
        tpm2_nvreadpublic_sha256="7" * 64,
        tpm2_nvread_path="/usr/bin/tpm2_nvread",
        tpm2_nvread_sha256="8" * 64,
        tpm2_nvincrement_path="/usr/bin/tpm2_nvincrement",
        tpm2_nvincrement_sha256="9" * 64,
        ptp_device_path=backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_DEVICE_PATH,
        ptp_sysfs_identity_sha256="a" * 64,
        ptp_clock_name="dcent-gnss-phc",
        ptp_domain_number=0,
        ptp_grandmaster_identity=_GM,
        ptp_uds_path=backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_UDS_PATH,
        ptp_time_source=0x20,
        ptp_max_abs_master_offset_ns=5_000_000,
        ptp_max_query_round_trip_ns=20_000_000,
        ptp_max_uncertainty_ns=26_000_000,
        pmc_path="/usr/sbin/pmc",
        pmc_sha256="b" * 64,
    )


def _parse(raw: bytes):
    return backend.parse_nano3_fixture_k230_monotonic_authority_backend_profile(
        profile_bytes=raw,
        expected_authority_id="nano3-authority-1",
        expected_journal_generation_id=_GENERATION,
        expected_authority_public_key=_AUTHORITY_PUBLIC_KEY,
    )


def test_selected_backend_profile_is_canonical_and_round_trips() -> None:
    profile = _profile()
    raw = backend.canonical_nano3_fixture_k230_monotonic_authority_backend_profile_bytes(profile)
    assert _parse(raw) == profile
    value = json.loads(raw)
    assert value["provider"] == "yubihsm2-tpm2-nv-linuxptp.v1"
    assert value["yubihsm2"]["authentication"]["mode"] == "asymmetric-p256"
    assert value["yubihsm2"]["signing_key"] == {
        "algorithm": "ed25519",
        "capabilities": ["sign-eddsa"],
        "domains": 1,
        "label": "DCENT Nano3 Authority",
        "object_id": 0x1234,
        "origin": "generated",
        "public_key_hex": _AUTHORITY_PUBLIC_KEY.hex(),
        "sequence": 7,
    }
    assert value["tpm2"]["nv_counter"]["type"] == "counter"
    assert value["ptp"]["grandmaster_identity"] == _GM
    assert value["requirements"]["system_wall_clock_forbidden"] is True
    assert all(item is False for item in value["claims"].values())


def test_resource_ids_include_redefinition_and_device_identity() -> None:
    profile = _profile()
    assert profile.counter_resource_id == f"tpm2-nv:0x01800100:name:{_NV_NAME}"
    assert profile.signer_resource_id == (
        "yubihsm2:12345678:asymmetric-key:0x1234:sequence:7"
    )
    assert profile.trusted_time_source_id == (
        "ptp:domain:0:grandmaster:001122.fffe.334455:phc:ptp0"
    )


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"yubihsm_connector_url": "http://localhost:12345"}, "connector"),
        ({"yubihsm_python_package_version": "3.1.1"}, "package version"),
        ({"tpm2_device_path": "/dev/tpm0"}, "resource-manager"),
        ({"pmc_path": "/usr/bin/pmc"}, "pmc path"),
        ({"ptp_time_source": 0xA0}, "must be GNSS"),
        ({"ptp_max_uncertainty_ns": 24_999_999}, "does not cover"),
        ({"counter_resource_id": "tpm2-nv:0x01800100"}, "not derived"),
    ],
)
def test_profile_refuses_backend_substitution(change: dict[str, object], match: str) -> None:
    with pytest.raises(backend.Nano3FixtureK230MonotonicAuthorityBackendProfileError, match=match):
        backend.validate_nano3_fixture_k230_monotonic_authority_backend_profile(
            replace(_profile(), **change)
        )


def test_parser_pins_parent_key_identity_credentials_and_algorithms() -> None:
    raw = backend.canonical_nano3_fixture_k230_monotonic_authority_backend_profile_bytes(_profile())
    with pytest.raises(backend.Nano3FixtureK230MonotonicAuthorityBackendProfileError, match="parent"):
        backend.parse_nano3_fixture_k230_monotonic_authority_backend_profile(
            profile_bytes=raw,
            expected_authority_id="other",
            expected_journal_generation_id=_GENERATION,
            expected_authority_public_key=_AUTHORITY_PUBLIC_KEY,
        )
    value = json.loads(raw)
    value["yubihsm2"]["authentication"]["private_key_credential"] = "wrong"
    mutated = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    with pytest.raises(backend.Nano3FixtureK230MonotonicAuthorityBackendProfileError, match="credential"):
        _parse(mutated)


def test_parser_refuses_noncanonical_duplicate_unknown_and_runtime_claims() -> None:
    raw = backend.canonical_nano3_fixture_k230_monotonic_authority_backend_profile_bytes(_profile())
    with pytest.raises(backend.Nano3FixtureK230MonotonicAuthorityBackendProfileError, match="canonical"):
        _parse(b" " + raw)
    duplicate = raw.replace(b'{"authority_id":', b'{"schema":"duplicate","authority_id":', 1)
    with pytest.raises(backend.Nano3FixtureK230MonotonicAuthorityBackendProfileError, match="duplicate"):
        _parse(duplicate)
    value = json.loads(raw)
    value["ptp"]["fallback_clock"] = "CLOCK_REALTIME"
    mutated = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    with pytest.raises(backend.Nano3FixtureK230MonotonicAuthorityBackendProfileError, match="fields differ"):
        _parse(mutated)
    value = json.loads(raw)
    value["claims"]["trusted_time_proven"] = True
    mutated = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    with pytest.raises(backend.Nano3FixtureK230MonotonicAuthorityBackendProfileError, match="claims differ"):
        _parse(mutated)


def test_proof_claims_and_requirements_are_constructor_inaccessible() -> None:
    profile = _profile()
    guarded = {
        item.name: item
        for item in fields(profile)
        if item.name.endswith("_proven") or item.name.startswith("authorizes_")
    }
    requirements = {
        item.name: item
        for item in fields(profile)
        if item.name.endswith("_required") or item.name == "system_wall_clock_forbidden"
    }
    assert guarded and requirements
    assert all(not item.init and getattr(profile, name) is False for name, item in guarded.items())
    assert all(
        not item.init and getattr(profile, name) is True for name, item in requirements.items()
    )
