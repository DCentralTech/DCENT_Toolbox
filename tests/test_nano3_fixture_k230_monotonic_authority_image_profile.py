# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
from dataclasses import fields, replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_image_profile as image_profile,
)


_AUTHORITY_ID = "nano3-authority-1"
_GENERATION_ID = "00000000-0000-4000-8000-000000000901"


def _ak_der() -> bytes:
    return ec.derive_private_key(7, ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _profile() -> image_profile.Nano3FixtureK230MonotonicAuthorityImageProfile:
    ak_der = _ak_der()
    return image_profile.Nano3FixtureK230MonotonicAuthorityImageProfile(
        schema=image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_PROFILE_SCHEMA,
        image_profile_id="00000000-0000-4000-8000-000000000902",
        image_profile_revision=1,
        authority_id=_AUTHORITY_ID,
        journal_generation_id=_GENERATION_ID,
        authority_firmware_sha256="1" * 64,
        authority_image_sha256="2" * 64,
        authority_boot_chain_sha256="3" * 64,
        journal_storage_identity_sha256="4" * 64,
        physical_qualification_sha256="b" * 64,
        image_model=image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_MODEL,
        architecture=(
            image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_ARCHITECTURE
        ),
        uki_path=image_profile.nano3_fixture_k230_monotonic_authority_uki_path("a" * 64),
        uki_sha256="3" * 64,
        systemd_stub_sha256="5" * 64,
        kernel_sha256="6" * 64,
        initrd_sha256="7" * 64,
        embedded_cmdline_sha256="8" * 64,
        rootfs_image_sha256="9" * 64,
        rootfs_verity_root_hash="a" * 64,
        rootfs_uuid="00000000-0000-4000-8000-000000000903",
        verity_hash_uuid="00000000-0000-4000-8000-000000000904",
        secure_boot_pk_sha256="b" * 64,
        secure_boot_kek_sha256="c" * 64,
        secure_boot_db_sha256="d" * 64,
        tpm2_ak_handle=image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AK_HANDLE,
        tpm2_ak_name_hex="000b" + "e" * 64,
        tpm2_ak_public_key_spki_der=ak_der,
        tpm2_ak_key_id="p256-spki-sha256:" + __import__("hashlib").sha256(ak_der).hexdigest(),
        baseline_pcrs=tuple(
            image_profile.Nano3FixtureK230MonotonicAuthorityExpectedPcr(
                index=index, sha256=f"{position + 1:x}" * 64
            )
            for position, index in enumerate(
                image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION
            )
        ),
        boot_phases=image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOT_PHASES,
        package_event_domain=(
            image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_EVENT_DOMAIN
        ),
        storage_event_domain=(
            image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STORAGE_EVENT_DOMAIN
        ),
        tpm2_tools_version=(
            image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION
        ),
        tpm2_quote_path="/usr/bin/tpm2_quote",
        tpm2_quote_sha256="e" * 64,
        tpm2_checkquote_path="/usr/bin/tpm2_checkquote",
        tpm2_checkquote_sha256="f" * 64,
    )


def _parse(raw: bytes):
    return image_profile.parse_nano3_fixture_k230_monotonic_authority_image_profile(
        profile_bytes=raw,
        expected_authority_id=_AUTHORITY_ID,
        expected_journal_generation_id=_GENERATION_ID,
    )


def test_image_profile_is_canonical_round_trippable_and_non_authorizing() -> None:
    profile = _profile()
    raw = image_profile.canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes(
        profile
    )
    parsed = _parse(raw)
    value = json.loads(raw)

    assert parsed == profile
    assert value["image"] == {
        "architecture": "x86_64",
        "base_image_semantics": "pre-provisioning-immutable-image",
        "deployment_materialization": (
            "verified-package-to-volatile-read-only-mounts.v1"
        ),
        "model": "x86_64-uefi-systemd-stub-uki-dm-verity.v1",
    }
    assert value["tpm2_attestation"]["pcr_bank"] == "sha256"
    assert [
        item["index"] for item in value["tpm2_attestation"]["baseline_pcrs"]
    ] == [0, 2, 4, 7, 11, 15]
    assert value["tpm2_attestation"]["package_event"]["pcr"] == 11
    assert value["tpm2_attestation"]["storage_event"]["pcr"] == 15
    assert all(value["requirements"].values())
    assert not any(value["claims"].values())


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"authority_boot_chain_sha256": "1" * 64}, "UKI digest"),
        ({"uki_path": "/EFI/Linux/dcent-nano3-authority.efi"}, "UKI path"),
        ({"rootfs_verity_root_hash": "1" * 64}, "UKI path"),
        ({"architecture": "aarch64"}, "architecture"),
        ({"tpm2_ak_handle": 0x81010003}, "handle"),
        ({"tpm2_quote_path": "/usr/local/bin/tpm2_quote"}, "path"),
        ({"tpm2_tools_version": "5.6"}, "security-qualified"),
        (
            {
                "baseline_pcrs": tuple(
                    item for item in _profile().baseline_pcrs if item.index != 2
                )
            },
            "PCR selection",
        ),
        ({"rootfs_uuid": _profile().verity_hash_uuid}, "must differ"),
    ],
)
def test_image_profile_refuses_substitution(change: dict[str, object], match: str) -> None:
    with pytest.raises(
        image_profile.Nano3FixtureK230MonotonicAuthorityImageProfileError,
        match=match,
    ):
        image_profile.validate_nano3_fixture_k230_monotonic_authority_image_profile(
            replace(_profile(), **change)
        )


def test_image_profile_requires_canonical_p256_attestation_key() -> None:
    ed25519_der = ed25519.Ed25519PrivateKey.from_private_bytes(b"k" * 32).public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with pytest.raises(
        image_profile.Nano3FixtureK230MonotonicAuthorityImageProfileError,
        match="NIST P-256",
    ):
        image_profile.validate_nano3_fixture_k230_monotonic_authority_image_profile(
            replace(
                _profile(),
                tpm2_ak_public_key_spki_der=ed25519_der,
                tpm2_ak_key_id=(
                    "p256-spki-sha256:"
                    + __import__("hashlib").sha256(ed25519_der).hexdigest()
                ),
            )
        )


def test_image_profile_parser_pins_parent_and_refuses_noncanonical_or_unknown() -> None:
    raw = image_profile.canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes(
        _profile()
    )
    with pytest.raises(
        image_profile.Nano3FixtureK230MonotonicAuthorityImageProfileError,
        match="parent identities",
    ):
        image_profile.parse_nano3_fixture_k230_monotonic_authority_image_profile(
            profile_bytes=raw,
            expected_authority_id="other-authority",
            expected_journal_generation_id=_GENERATION_ID,
        )
    with pytest.raises(
        image_profile.Nano3FixtureK230MonotonicAuthorityImageProfileError,
        match="canonical",
    ):
        _parse(b" " + raw)
    duplicate = raw.replace(b'{"authority":', b'{"schema":"duplicate","authority":', 1)
    with pytest.raises(
        image_profile.Nano3FixtureK230MonotonicAuthorityImageProfileError,
        match="duplicate",
    ):
        _parse(duplicate)
    value = json.loads(raw)
    value["image"]["mutable_overlay"] = True
    mutated = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )
    with pytest.raises(
        image_profile.Nano3FixtureK230MonotonicAuthorityImageProfileError,
        match="image fields differ",
    ):
        _parse(mutated)


def test_image_profile_claims_and_requirements_are_constructor_inaccessible() -> None:
    profile = _profile()
    claims = {
        item.name: item
        for item in fields(profile)
        if item.name.endswith("_proven") or item.name.startswith("authorizes_")
    }
    requirements = {
        item.name: item for item in fields(profile) if item.name.endswith("_required")
    }
    assert claims and requirements
    assert all(not item.init and getattr(profile, name) is False for name, item in claims.items())
    assert all(
        not item.init and getattr(profile, name) is True
        for name, item in requirements.items()
    )
