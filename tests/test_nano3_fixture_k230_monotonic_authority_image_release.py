# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_image_profile as image_profile,
)
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_image_release as image_release,
)
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_image_release_main as release_main,
)


_ROOT_HASH = "f77f0126c2410b7925b27ae224dafcfc4aeec00bfe9661ccf771f16f078ef993"


def _cmdline_sha256() -> str:
    value = (
        f"roothash={_ROOT_HASH} console=ttyS0,115200n8 quiet loglevel=4 "
        "rd.systemd.show_status=auto systemd.show_status=auto "
        "systemd.gpt_auto_root=1 ro"
    ).encode("ascii") + b"\x00"
    return hashlib.sha256(value).hexdigest()


def _identity(
    *, development: bool = False
) -> image_release.Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity:
    return image_release.Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity(
        schema=(
            image_release.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_IDENTITY_SCHEMA
        ),
        development=development,
        metadata_sha256="1" * 64,
        source_commit="2" * 40,
        source_tree_manifest_sha256="3" * 64,
        secure_boot_signing_certificate_sha256="4" * 64,
        pcr_signing_certificate_sha256="5" * 64,
        image_id=image_release.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_ID,
        image_version=(
            image_release.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_VERSION
        ),
        architecture=image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_ARCHITECTURE,
        image_model=image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_MODEL,
        authority_image_bytes=(
            image_release.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_BYTES
        ),
        authority_image_sha256="6" * 64,
        uki_path=image_profile.nano3_fixture_k230_monotonic_authority_uki_path(
            _ROOT_HASH
        ),
        uki_sha256="7" * 64,
        systemd_stub_sha256=(
            image_release.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SYSTEMD_STUB_SHA256
        ),
        kernel_sha256="8" * 64,
        initrd_sha256="9" * 64,
        embedded_cmdline_sha256=_cmdline_sha256(),
        rootfs_image_sha256="a" * 64,
        rootfs_verity_image_sha256="b" * 64,
        rootfs_verity_root_hash=_ROOT_HASH,
        rootfs_uuid=image_release.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ROOTFS_UUID,
        verity_hash_uuid=str(uuid.UUID(_ROOT_HASH[32:])),
        tpm2_tools_version=(
            image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION
        ),
        tpm2_quote_path="/usr/bin/tpm2_quote",
        tpm2_quote_sha256="c" * 64,
        tpm2_checkquote_path="/usr/bin/tpm2_checkquote",
        tpm2_checkquote_sha256="c" * 64,
    )


def _qualification(
) -> image_release.Nano3FixtureK230MonotonicAuthorityImageQualification:
    ak_der = ec.derive_private_key(11, ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return image_release.Nano3FixtureK230MonotonicAuthorityImageQualification(
        schema=(
            image_release.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_SCHEMA
        ),
        qualification_id="00000000-0000-4000-8000-000000000a00",
        qualified_at_utc=1_787_461_200,
        image_profile_id="00000000-0000-4000-8000-000000000a01",
        image_profile_revision=1,
        authority_id="nano3-authority-production-1",
        journal_generation_id="00000000-0000-4000-8000-000000000a02",
        authority_firmware_sha256="d" * 64,
        authority_firmware_evidence_sha256="4" * 64,
        journal_storage_identity_sha256="e" * 64,
        journal_storage_evidence_sha256="5" * 64,
        secure_boot_pk_sha256="f" * 64,
        secure_boot_kek_sha256="1" * 64,
        secure_boot_db_sha256="2" * 64,
        secure_boot_enrollment_evidence_sha256="6" * 64,
        authorized_uki_signing_certificate_sha256="4" * 64,
        authorized_pcr_signing_certificate_sha256="5" * 64,
        tpm2_ak_name_hex="000b" + "3" * 64,
        tpm2_ak_public_key_spki_der=ak_der,
        tpm2_ak_key_id="p256-spki-sha256:" + hashlib.sha256(ak_der).hexdigest(),
        tpm2_ak_evidence_sha256="7" * 64,
        baseline_pcrs=tuple(
            image_profile.Nano3FixtureK230MonotonicAuthorityExpectedPcr(
                index=index, sha256=f"{position + 4:x}" * 64
            )
            for position, index in enumerate(
                image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION
            )
        ),
        baseline_event_log_evidence_sha256="8" * 64,
    )


def test_release_identity_is_canonical_and_round_trippable() -> None:
    identity = _identity(development=True)
    raw = image_release.canonical_nano3_fixture_k230_monotonic_authority_image_release_identity_bytes(
        identity
    )

    assert (
        image_release.parse_nano3_fixture_k230_monotonic_authority_image_release_identity(
            raw
        )
        == identity
    )
    document = json.loads(raw)
    assert document["build"]["development"] is True
    assert document["image"]["base_image_bytes"] == 1_557_200_896
    assert document["unified_kernel_image"]["path"].endswith(
        f"-{_ROOT_HASH}.efi"
    )


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"authority_image_bytes": 1}, "byte length"),
        ({"uki_path": "/EFI/Linux/fixed.efi"}, "UKI path"),
        ({"embedded_cmdline_sha256": "d" * 64}, "command-line"),
        ({"verity_hash_uuid": str(uuid.uuid4())}, "partition UUID"),
        ({"tpm2_checkquote_sha256": "d" * 64}, "quote tool"),
        ({"pcr_signing_certificate_sha256": "4" * 64}, "must differ"),
    ],
)
def test_release_identity_refuses_substitution(
    change: dict[str, object], match: str
) -> None:
    with pytest.raises(
        image_release.Nano3FixtureK230MonotonicAuthorityImageReleaseError,
        match=match,
    ):
        image_release.validate_nano3_fixture_k230_monotonic_authority_image_release_identity(
            replace(_identity(), **change)
        )


def test_release_identity_parser_refuses_unknown_duplicate_and_noncanonical() -> None:
    raw = image_release.canonical_nano3_fixture_k230_monotonic_authority_image_release_identity_bytes(
        _identity()
    )
    document = json.loads(raw)
    document["image"]["alias"] = "forbidden"
    unknown = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )
    with pytest.raises(
        image_release.Nano3FixtureK230MonotonicAuthorityImageReleaseError,
        match="image fields differ",
    ):
        image_release.parse_nano3_fixture_k230_monotonic_authority_image_release_identity(
            unknown
        )
    duplicate = raw.replace(b'{"build":', b'{"schema":"duplicate","build":', 1)
    with pytest.raises(
        image_release.Nano3FixtureK230MonotonicAuthorityImageReleaseError,
        match="duplicate",
    ):
        image_release.parse_nano3_fixture_k230_monotonic_authority_image_release_identity(
            duplicate
        )
    with pytest.raises(
        image_release.Nano3FixtureK230MonotonicAuthorityImageReleaseError,
        match="canonical",
    ):
        image_release.parse_nano3_fixture_k230_monotonic_authority_image_release_identity(
            b" " + raw
        )


def test_physical_qualification_is_canonical_and_round_trippable() -> None:
    qualification = _qualification()
    raw = image_release.canonical_nano3_fixture_k230_monotonic_authority_image_qualification_bytes(
        qualification
    )

    assert (
        image_release.parse_nano3_fixture_k230_monotonic_authority_image_qualification(
            raw
        )
        == qualification
    )
    document = json.loads(raw)
    assert document["authority"]["firmware_evidence_sha256"] == "4" * 64
    assert document["secure_boot"]["enrollment_evidence_sha256"] == "6" * 64
    assert document["tpm2_attestation"]["baseline_pcrs"][0]["index"] == 0


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"schema": "wrong"}, "schema"),
        ({"qualified_at_utc": -1}, "timestamp"),
        ({"authority_firmware_evidence_sha256": "0" * 64}, "evidence"),
        ({"tpm2_ak_key_id": "p256-spki-sha256:" + "0" * 64}, "public key"),
        ({"baseline_pcrs": _qualification().baseline_pcrs[:-1]}, "PCR selection"),
    ],
)
def test_physical_qualification_refuses_substitution(
    change: dict[str, object], match: str
) -> None:
    with pytest.raises(
        image_release.Nano3FixtureK230MonotonicAuthorityImageReleaseError,
        match=match,
    ):
        image_release.validate_nano3_fixture_k230_monotonic_authority_image_qualification(
            replace(_qualification(), **change)
        )


def test_profile_compiler_joins_release_and_physical_qualification() -> None:
    identity = _identity()
    qualification = _qualification()

    profile = image_release.compile_nano3_fixture_k230_monotonic_authority_image_profile(
        release_identity=identity,
        qualification=qualification,
    )

    assert profile.authority_image_sha256 == identity.authority_image_sha256
    assert profile.authority_boot_chain_sha256 == identity.uki_sha256
    assert profile.uki_path == identity.uki_path
    assert profile.authority_firmware_sha256 == qualification.authority_firmware_sha256
    assert profile.physical_qualification_sha256 == hashlib.sha256(
        image_release.canonical_nano3_fixture_k230_monotonic_authority_image_qualification_bytes(
            qualification
        )
    ).hexdigest()
    assert profile.baseline_pcrs == qualification.baseline_pcrs
    assert profile.image_built_proven is False
    assert profile.authorizes_device_contact is False
    assert profile.authorizes_mutation is False


def test_profile_compiler_refuses_development_or_unjoined_signers() -> None:
    with pytest.raises(
        image_release.Nano3FixtureK230MonotonicAuthorityImageReleaseError,
        match="development",
    ):
        image_release.compile_nano3_fixture_k230_monotonic_authority_image_profile(
            release_identity=_identity(development=True),
            qualification=_qualification(),
        )
    with pytest.raises(
        image_release.Nano3FixtureK230MonotonicAuthorityImageReleaseError,
        match="signing certificate",
    ):
        image_release.compile_nano3_fixture_k230_monotonic_authority_image_profile(
            release_identity=_identity(),
            qualification=replace(
                _qualification(),
                authorized_uki_signing_certificate_sha256="a" * 64,
            ),
        )


def test_offline_cli_compiles_profile_atomically(tmp_path, capsys) -> None:
    identity_path = tmp_path / "identity.json"
    qualification_path = tmp_path / "qualification.json"
    output_path = tmp_path / "profile.json"
    identity_path.write_bytes(
        image_release.canonical_nano3_fixture_k230_monotonic_authority_image_release_identity_bytes(
            _identity()
        )
    )
    qualification_path.write_bytes(
        image_release.canonical_nano3_fixture_k230_monotonic_authority_image_qualification_bytes(
            _qualification()
        )
    )

    assert (
        release_main.main(
            [
                "--identity",
                str(identity_path),
                "--qualification",
                str(qualification_path),
                "--output",
                str(output_path),
            ]
        )
        == 0
    )
    payload = output_path.read_bytes()
    profile = image_profile.parse_nano3_fixture_k230_monotonic_authority_image_profile(
        profile_bytes=payload,
        expected_authority_id=_qualification().authority_id,
        expected_journal_generation_id=_qualification().journal_generation_id,
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["profile_sha256"] == hashlib.sha256(payload).hexdigest()
    assert profile.authority_image_sha256 == _identity().authority_image_sha256
    assert oct(output_path.stat().st_mode & 0o777) == "0o444"


def test_offline_cli_refuses_development_and_existing_output(tmp_path) -> None:
    identity_path = tmp_path / "identity.json"
    qualification_path = tmp_path / "qualification.json"
    output_path = tmp_path / "profile.json"
    qualification_path.write_bytes(
        image_release.canonical_nano3_fixture_k230_monotonic_authority_image_qualification_bytes(
            _qualification()
        )
    )
    identity_path.write_bytes(
        image_release.canonical_nano3_fixture_k230_monotonic_authority_image_release_identity_bytes(
            _identity(development=True)
        )
    )
    with pytest.raises(SystemExit, match="2"):
        release_main.main(
            [
                "--identity",
                str(identity_path),
                "--qualification",
                str(qualification_path),
                "--output",
                str(output_path),
            ]
        )
    assert not output_path.exists()

    identity_path.write_bytes(
        image_release.canonical_nano3_fixture_k230_monotonic_authority_image_release_identity_bytes(
            _identity()
        )
    )
    output_path.write_bytes(b"keep\n")
    with pytest.raises(SystemExit, match="2"):
        release_main.main(
            [
                "--identity",
                str(identity_path),
                "--qualification",
                str(qualification_path),
                "--output",
                str(output_path),
            ]
        )
    assert output_path.read_bytes() == b"keep\n"
