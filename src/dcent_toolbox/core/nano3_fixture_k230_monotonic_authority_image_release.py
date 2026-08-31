# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Compile a measured authority image profile without transcribing build data.

The release identity is emitted from, and independently recomputed against,
one immutable authority-image output directory.  Physical specimen values stay
in a separate qualification object.  Compilation refuses development builds
and joins the image signing certificates to that qualification before creating
the package-signable measured-image profile.

This module does not provision firmware, keys, TPM objects, PCR baselines, or
storage.  It makes those external inputs explicit and cannot promote evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, fields
from typing import Mapping, Tuple

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_profile import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOT_PHASES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_ARCHITECTURE,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_MODEL,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_PROFILE_SCHEMA,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_EVENT_DOMAIN,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STORAGE_EVENT_DOMAIN,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AK_HANDLE,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION,
    Nano3FixtureK230MonotonicAuthorityExpectedPcr,
    Nano3FixtureK230MonotonicAuthorityImageProfile,
    nano3_fixture_k230_monotonic_authority_uki_path,
    validate_nano3_fixture_k230_monotonic_authority_image_profile,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_IDENTITY_SCHEMA = (
    "dcent.nano3.authority-image-release-identity.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_SCHEMA = (
    "dcent.nano3.authority-image-qualification.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_ID = "dcent-nano3-authority"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_VERSION = "0.1.0"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_BYTES = 1_557_200_896
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ROOTFS_UUID = (
    "c24ce646-6884-4b6c-82ee-6fca37219006"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SYSTEMD_STUB_SHA256 = (
    "45688b1614952ccac1c0386f0d68f6018ea72a842fe1fc56d7c61c8cc3536de5"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_IDENTITY_MAX_BYTES = 64 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_MAX_BYTES = 64 * 1024


class Nano3FixtureK230MonotonicAuthorityImageReleaseError(RuntimeError):
    """The authority image release identity or qualification failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity:
    schema: str
    development: bool
    metadata_sha256: str
    source_commit: str
    source_tree_manifest_sha256: str
    secure_boot_signing_certificate_sha256: str
    pcr_signing_certificate_sha256: str
    image_id: str
    image_version: str
    architecture: str
    image_model: str
    authority_image_bytes: int
    authority_image_sha256: str
    uki_path: str
    uki_sha256: str
    systemd_stub_sha256: str
    kernel_sha256: str
    initrd_sha256: str
    embedded_cmdline_sha256: str
    rootfs_image_sha256: str
    rootfs_verity_image_sha256: str
    rootfs_verity_root_hash: str
    rootfs_uuid: str
    verity_hash_uuid: str
    tpm2_tools_version: str
    tpm2_quote_path: str
    tpm2_quote_sha256: str
    tpm2_checkquote_path: str
    tpm2_checkquote_sha256: str


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityImageQualification:
    schema: str
    qualification_id: str
    qualified_at_utc: int
    image_profile_id: str
    image_profile_revision: int
    authority_id: str
    journal_generation_id: str
    authority_firmware_sha256: str
    authority_firmware_evidence_sha256: str
    journal_storage_identity_sha256: str
    journal_storage_evidence_sha256: str
    secure_boot_pk_sha256: str
    secure_boot_kek_sha256: str
    secure_boot_db_sha256: str
    secure_boot_enrollment_evidence_sha256: str
    authorized_uki_signing_certificate_sha256: str
    authorized_pcr_signing_certificate_sha256: str
    tpm2_ak_name_hex: str
    tpm2_ak_public_key_spki_der: bytes
    tpm2_ak_key_id: str
    tpm2_ak_evidence_sha256: str
    baseline_pcrs: Tuple[Nano3FixtureK230MonotonicAuthorityExpectedPcr, ...]
    baseline_event_log_evidence_sha256: str


_IDENTITY_FIELDS = frozenset(
    item.name for item in fields(Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity)
)


def _fail(message: str) -> None:
    raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(message)


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
        or value == "0" * 64
    ):
        _fail(f"{context} must be a lowercase nonzero SHA-256")
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        _fail(f"{context} must be a canonical nonzero UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            f"{context} must be a canonical nonzero UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != value:
        _fail(f"{context} must be a canonical nonzero UUID")
    return value


def _mapping(
    identity: Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity,
) -> dict[str, object]:
    return {
        "build": {
            "development": identity.development,
            "metadata_sha256": identity.metadata_sha256,
            "pcr_signing_certificate_sha256": (
                identity.pcr_signing_certificate_sha256
            ),
            "secure_boot_signing_certificate_sha256": (
                identity.secure_boot_signing_certificate_sha256
            ),
            "source_commit": identity.source_commit,
            "source_tree_manifest_sha256": identity.source_tree_manifest_sha256,
        },
        "image": {
            "architecture": identity.architecture,
            "base_image_bytes": identity.authority_image_bytes,
            "base_image_sha256": identity.authority_image_sha256,
            "id": identity.image_id,
            "model": identity.image_model,
            "version": identity.image_version,
        },
        "rootfs": {
            "image_sha256": identity.rootfs_image_sha256,
            "rootfs_uuid": identity.rootfs_uuid,
            "verity_hash_image_sha256": identity.rootfs_verity_image_sha256,
            "verity_hash_uuid": identity.verity_hash_uuid,
            "verity_root_hash": identity.rootfs_verity_root_hash,
        },
        "schema": identity.schema,
        "tpm2_tools": {
            "tpm2_checkquote_path": identity.tpm2_checkquote_path,
            "tpm2_checkquote_sha256": identity.tpm2_checkquote_sha256,
            "tpm2_quote_path": identity.tpm2_quote_path,
            "tpm2_quote_sha256": identity.tpm2_quote_sha256,
            "version": identity.tpm2_tools_version,
        },
        "unified_kernel_image": {
            "embedded_cmdline_sha256": identity.embedded_cmdline_sha256,
            "initrd_sha256": identity.initrd_sha256,
            "kernel_sha256": identity.kernel_sha256,
            "path": identity.uki_path,
            "sha256": identity.uki_sha256,
            "systemd_stub_sha256": identity.systemd_stub_sha256,
        },
    }


def validate_nano3_fixture_k230_monotonic_authority_image_release_identity(
    identity: Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity,
) -> Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity:
    if type(identity) is not Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity:
        _fail("exact authority image release identity is required")
    if set(item.name for item in fields(identity)) != _IDENTITY_FIELDS:
        _fail("authority image release identity fields differ")
    if (
        identity.schema
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_IDENTITY_SCHEMA
        or identity.image_id
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_ID
        or identity.image_version
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_VERSION
        or identity.architecture
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_ARCHITECTURE
        or identity.image_model
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_MODEL
    ):
        _fail("authority image release schema or image identity differs")
    if type(identity.development) is not bool:
        _fail("authority image development marker must be exact")
    if re.fullmatch(r"[0-9a-f]{40}", identity.source_commit) is None:
        _fail("authority image source commit must be exact lowercase Git identity")
    if identity.authority_image_bytes != (
        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_BYTES
    ):
        _fail("authority image byte length differs from the release contract")
    for value, context in (
        (identity.metadata_sha256, "build metadata"),
        (identity.source_tree_manifest_sha256, "source tree manifest"),
        (
            identity.secure_boot_signing_certificate_sha256,
            "Secure Boot signing certificate",
        ),
        (identity.pcr_signing_certificate_sha256, "PCR signing certificate"),
        (identity.authority_image_sha256, "authority base image"),
        (identity.uki_sha256, "UKI"),
        (identity.systemd_stub_sha256, "systemd stub"),
        (identity.kernel_sha256, "kernel"),
        (identity.initrd_sha256, "initrd"),
        (identity.embedded_cmdline_sha256, "embedded kernel command line"),
        (identity.rootfs_image_sha256, "root filesystem image"),
        (identity.rootfs_verity_image_sha256, "root filesystem verity image"),
        (identity.rootfs_verity_root_hash, "root filesystem verity root"),
        (identity.tpm2_quote_sha256, "tpm2_quote executable"),
        (identity.tpm2_checkquote_sha256, "tpm2_checkquote executable"),
    ):
        _sha256(value, context)
    if (
        identity.secure_boot_signing_certificate_sha256
        == identity.pcr_signing_certificate_sha256
    ):
        _fail("Secure Boot and PCR signing certificate identities must differ")
    expected_uki_path = nano3_fixture_k230_monotonic_authority_uki_path(
        identity.rootfs_verity_root_hash
    )
    if identity.uki_path != expected_uki_path:
        _fail("UKI path differs from the verity-root-qualified image contract")
    expected_cmdline = (
        f"roothash={identity.rootfs_verity_root_hash} "
        "console=ttyS0,115200n8 quiet loglevel=4 "
        "rd.systemd.show_status=auto systemd.show_status=auto "
        "systemd.gpt_auto_root=1 ro"
    ).encode("ascii") + b"\x00"
    if identity.embedded_cmdline_sha256 != hashlib.sha256(expected_cmdline).hexdigest():
        _fail("embedded kernel command-line digest differs")
    if identity.systemd_stub_sha256 != (
        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SYSTEMD_STUB_SHA256
    ):
        _fail("systemd stub digest differs from the pinned image contract")
    if identity.rootfs_uuid != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ROOTFS_UUID:
        _fail("root filesystem UUID differs from the pinned image contract")
    _uuid(identity.rootfs_uuid, "root filesystem UUID")
    expected_verity_uuid = str(uuid.UUID(identity.rootfs_verity_root_hash[32:]))
    if identity.verity_hash_uuid != expected_verity_uuid:
        _fail("verity hash partition UUID differs from the root hash")
    if (
        identity.tpm2_tools_version
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION
        or identity.tpm2_quote_path != "/usr/bin/tpm2_quote"
        or identity.tpm2_checkquote_path != "/usr/bin/tpm2_checkquote"
        or identity.tpm2_quote_sha256 != identity.tpm2_checkquote_sha256
    ):
        _fail("TPM2 quote tool identity differs from the image contract")
    return identity


def canonical_nano3_fixture_k230_monotonic_authority_image_release_identity_bytes(
    identity: Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity,
) -> bytes:
    document = _mapping(
        validate_nano3_fixture_k230_monotonic_authority_image_release_identity(identity)
    )
    return (
        json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail(f"authority image release identity contains duplicate field: {key}")
        result[key] = value
    return result


def _exact_mapping(value: object, keys: set[str], context: str) -> Mapping[str, object]:
    if type(value) is not dict or set(value) != keys:
        _fail(f"authority image release {context} fields differ")
    return value


def parse_nano3_fixture_k230_monotonic_authority_image_release_identity(
    identity_bytes: bytes,
) -> Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity:
    if (
        type(identity_bytes) is not bytes
        or not identity_bytes
        or len(identity_bytes)
        > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_IDENTITY_MAX_BYTES
    ):
        _fail("authority image release identity bytes are invalid or oversized")
    try:
        raw = json.loads(identity_bytes.decode("ascii"), object_pairs_hook=_object_pairs)
    except Nano3FixtureK230MonotonicAuthorityImageReleaseError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            "authority image release identity is not valid bounded ASCII JSON"
        ) from exc
    top = _exact_mapping(
        raw,
        {"build", "image", "rootfs", "schema", "tpm2_tools", "unified_kernel_image"},
        "top-level",
    )
    build = _exact_mapping(
        top["build"],
        {
            "development",
            "metadata_sha256",
            "pcr_signing_certificate_sha256",
            "secure_boot_signing_certificate_sha256",
            "source_commit",
            "source_tree_manifest_sha256",
        },
        "build",
    )
    image = _exact_mapping(
        top["image"],
        {"architecture", "base_image_bytes", "base_image_sha256", "id", "model", "version"},
        "image",
    )
    rootfs = _exact_mapping(
        top["rootfs"],
        {
            "image_sha256",
            "rootfs_uuid",
            "verity_hash_image_sha256",
            "verity_hash_uuid",
            "verity_root_hash",
        },
        "rootfs",
    )
    tools = _exact_mapping(
        top["tpm2_tools"],
        {
            "tpm2_checkquote_path",
            "tpm2_checkquote_sha256",
            "tpm2_quote_path",
            "tpm2_quote_sha256",
            "version",
        },
        "TPM2 tools",
    )
    uki = _exact_mapping(
        top["unified_kernel_image"],
        {
            "embedded_cmdline_sha256",
            "initrd_sha256",
            "kernel_sha256",
            "path",
            "sha256",
            "systemd_stub_sha256",
        },
        "UKI",
    )
    identity = Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity(
        schema=top["schema"],
        development=build["development"],
        metadata_sha256=build["metadata_sha256"],
        source_commit=build["source_commit"],
        source_tree_manifest_sha256=build["source_tree_manifest_sha256"],
        secure_boot_signing_certificate_sha256=(
            build["secure_boot_signing_certificate_sha256"]
        ),
        pcr_signing_certificate_sha256=build["pcr_signing_certificate_sha256"],
        image_id=image["id"],
        image_version=image["version"],
        architecture=image["architecture"],
        image_model=image["model"],
        authority_image_bytes=image["base_image_bytes"],
        authority_image_sha256=image["base_image_sha256"],
        uki_path=uki["path"],
        uki_sha256=uki["sha256"],
        systemd_stub_sha256=uki["systemd_stub_sha256"],
        kernel_sha256=uki["kernel_sha256"],
        initrd_sha256=uki["initrd_sha256"],
        embedded_cmdline_sha256=uki["embedded_cmdline_sha256"],
        rootfs_image_sha256=rootfs["image_sha256"],
        rootfs_verity_image_sha256=rootfs["verity_hash_image_sha256"],
        rootfs_verity_root_hash=rootfs["verity_root_hash"],
        rootfs_uuid=rootfs["rootfs_uuid"],
        verity_hash_uuid=rootfs["verity_hash_uuid"],
        tpm2_tools_version=tools["version"],
        tpm2_quote_path=tools["tpm2_quote_path"],
        tpm2_quote_sha256=tools["tpm2_quote_sha256"],
        tpm2_checkquote_path=tools["tpm2_checkquote_path"],
        tpm2_checkquote_sha256=tools["tpm2_checkquote_sha256"],
    )
    validated = validate_nano3_fixture_k230_monotonic_authority_image_release_identity(
        identity
    )
    if (
        canonical_nano3_fixture_k230_monotonic_authority_image_release_identity_bytes(
            validated
        )
        != identity_bytes
    ):
        _fail("authority image release identity is not canonical")
    return validated


def _identifier(value: object, context: str) -> str:
    if (
        type(value) is not str
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,254}[A-Za-z0-9]", value)
        is None
    ):
        _fail(f"{context} must be bounded ASCII")
    return value


def _qualification_mapping(
    qualification: Nano3FixtureK230MonotonicAuthorityImageQualification,
) -> dict[str, object]:
    return {
        "authority": {
            "authority_id": qualification.authority_id,
            "firmware_evidence_sha256": (
                qualification.authority_firmware_evidence_sha256
            ),
            "firmware_sha256": qualification.authority_firmware_sha256,
            "journal_generation_id": qualification.journal_generation_id,
            "journal_storage_evidence_sha256": (
                qualification.journal_storage_evidence_sha256
            ),
            "journal_storage_identity_sha256": (
                qualification.journal_storage_identity_sha256
            ),
        },
        "image_profile": {
            "image_profile_id": qualification.image_profile_id,
            "image_profile_revision": qualification.image_profile_revision,
        },
        "qualification_id": qualification.qualification_id,
        "qualified_at_utc": qualification.qualified_at_utc,
        "schema": qualification.schema,
        "secure_boot": {
            "authorized_pcr_signing_certificate_sha256": (
                qualification.authorized_pcr_signing_certificate_sha256
            ),
            "authorized_uki_signing_certificate_sha256": (
                qualification.authorized_uki_signing_certificate_sha256
            ),
            "db_sha256": qualification.secure_boot_db_sha256,
            "enrollment_evidence_sha256": (
                qualification.secure_boot_enrollment_evidence_sha256
            ),
            "kek_sha256": qualification.secure_boot_kek_sha256,
            "pk_sha256": qualification.secure_boot_pk_sha256,
        },
        "tpm2_attestation": {
            "attestation_key": {
                "evidence_sha256": qualification.tpm2_ak_evidence_sha256,
                "key_id": qualification.tpm2_ak_key_id,
                "name_hex": qualification.tpm2_ak_name_hex,
                "public_key_spki_der_hex": (
                    qualification.tpm2_ak_public_key_spki_der.hex()
                ),
            },
            "baseline_event_log_evidence_sha256": (
                qualification.baseline_event_log_evidence_sha256
            ),
            "baseline_pcrs": [
                {"index": item.index, "sha256": item.sha256}
                for item in qualification.baseline_pcrs
            ],
        },
    }


def validate_nano3_fixture_k230_monotonic_authority_image_qualification(
    qualification: Nano3FixtureK230MonotonicAuthorityImageQualification,
) -> Nano3FixtureK230MonotonicAuthorityImageQualification:
    if type(qualification) is not Nano3FixtureK230MonotonicAuthorityImageQualification:
        _fail("exact physical authority image qualification is required")
    if (
        qualification.schema
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_SCHEMA
    ):
        _fail("authority image qualification schema differs")
    _uuid(qualification.qualification_id, "authority image qualification ID")
    _uuid(qualification.image_profile_id, "authority image profile ID")
    _uuid(qualification.journal_generation_id, "journal generation ID")
    if (
        type(qualification.qualified_at_utc) is not int
        or not 0 <= qualification.qualified_at_utc <= 0x7FFF_FFFF_FFFF_FFFF
    ):
        _fail("authority image qualification timestamp is invalid")
    if (
        type(qualification.image_profile_revision) is not int
        or not 1 <= qualification.image_profile_revision <= 0xFFFF
    ):
        _fail("authority image profile revision is invalid")
    _identifier(qualification.authority_id, "authority ID")
    for value, context in (
        (qualification.authority_firmware_sha256, "authority firmware"),
        (
            qualification.authority_firmware_evidence_sha256,
            "authority firmware evidence",
        ),
        (
            qualification.journal_storage_identity_sha256,
            "journal storage identity",
        ),
        (
            qualification.journal_storage_evidence_sha256,
            "journal storage evidence",
        ),
        (qualification.secure_boot_pk_sha256, "Secure Boot PK"),
        (qualification.secure_boot_kek_sha256, "Secure Boot KEK"),
        (qualification.secure_boot_db_sha256, "Secure Boot db"),
        (
            qualification.secure_boot_enrollment_evidence_sha256,
            "Secure Boot enrollment evidence",
        ),
        (
            qualification.authorized_uki_signing_certificate_sha256,
            "authorized UKI signing certificate",
        ),
        (
            qualification.authorized_pcr_signing_certificate_sha256,
            "authorized PCR signing certificate",
        ),
        (qualification.tpm2_ak_evidence_sha256, "TPM attestation key evidence"),
        (
            qualification.baseline_event_log_evidence_sha256,
            "baseline event-log evidence",
        ),
    ):
        _sha256(value, context)
    if (
        qualification.authorized_uki_signing_certificate_sha256
        == qualification.authorized_pcr_signing_certificate_sha256
    ):
        _fail("qualified UKI and PCR signing certificate identities must differ")
    if (
        type(qualification.tpm2_ak_name_hex) is not str
        or re.fullmatch(r"000b[0-9a-f]{64}", qualification.tpm2_ak_name_hex) is None
    ):
        _fail("qualified TPM attestation key Name must be an exact sha256 TPM2B_NAME")
    if (
        type(qualification.tpm2_ak_public_key_spki_der) is not bytes
        or not qualification.tpm2_ak_public_key_spki_der
        or len(qualification.tpm2_ak_public_key_spki_der) > 1024
    ):
        _fail("qualified TPM attestation public key DER is invalid")
    expected_key_id = (
        "p256-spki-sha256:"
        + hashlib.sha256(qualification.tpm2_ak_public_key_spki_der).hexdigest()
    )
    if qualification.tpm2_ak_key_id != expected_key_id:
        _fail("qualified TPM attestation key ID differs from its public key")
    if type(qualification.baseline_pcrs) is not tuple or tuple(
        item.index for item in qualification.baseline_pcrs
    ) != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION:
        _fail("qualified baseline PCR selection differs from the image contract")
    for item in qualification.baseline_pcrs:
        if type(item) is not Nano3FixtureK230MonotonicAuthorityExpectedPcr:
            _fail("qualified baseline PCR item is not exact")
        _sha256(item.sha256, f"qualified baseline PCR {item.index}")
    return qualification


def canonical_nano3_fixture_k230_monotonic_authority_image_qualification_bytes(
    qualification: Nano3FixtureK230MonotonicAuthorityImageQualification,
) -> bytes:
    document = _qualification_mapping(
        validate_nano3_fixture_k230_monotonic_authority_image_qualification(
            qualification
        )
    )
    return (
        json.dumps(
            document,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _hex_bytes(value: object, context: str) -> bytes:
    if type(value) is not str or not value or len(value) % 2:
        _fail(f"{context} is not exact lowercase hex")
    try:
        result = bytes.fromhex(value)
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            f"{context} is not exact lowercase hex"
        ) from exc
    if result.hex() != value:
        _fail(f"{context} is not exact lowercase hex")
    return result


def parse_nano3_fixture_k230_monotonic_authority_image_qualification(
    qualification_bytes: bytes,
) -> Nano3FixtureK230MonotonicAuthorityImageQualification:
    if (
        type(qualification_bytes) is not bytes
        or not qualification_bytes
        or len(qualification_bytes)
        > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_MAX_BYTES
    ):
        _fail("authority image qualification bytes are invalid or oversized")
    try:
        raw = json.loads(
            qualification_bytes.decode("ascii"), object_pairs_hook=_object_pairs
        )
    except Nano3FixtureK230MonotonicAuthorityImageReleaseError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            "authority image qualification is not valid bounded ASCII JSON"
        ) from exc
    top = _exact_mapping(
        raw,
        {
            "authority",
            "image_profile",
            "qualification_id",
            "qualified_at_utc",
            "schema",
            "secure_boot",
            "tpm2_attestation",
        },
        "qualification top-level",
    )
    authority = _exact_mapping(
        top["authority"],
        {
            "authority_id",
            "firmware_evidence_sha256",
            "firmware_sha256",
            "journal_generation_id",
            "journal_storage_evidence_sha256",
            "journal_storage_identity_sha256",
        },
        "qualification authority",
    )
    profile = _exact_mapping(
        top["image_profile"],
        {"image_profile_id", "image_profile_revision"},
        "qualification image profile",
    )
    secure_boot = _exact_mapping(
        top["secure_boot"],
        {
            "authorized_pcr_signing_certificate_sha256",
            "authorized_uki_signing_certificate_sha256",
            "db_sha256",
            "enrollment_evidence_sha256",
            "kek_sha256",
            "pk_sha256",
        },
        "qualification Secure Boot",
    )
    tpm = _exact_mapping(
        top["tpm2_attestation"],
        {
            "attestation_key",
            "baseline_event_log_evidence_sha256",
            "baseline_pcrs",
        },
        "qualification TPM2",
    )
    ak = _exact_mapping(
        tpm["attestation_key"],
        {"evidence_sha256", "key_id", "name_hex", "public_key_spki_der_hex"},
        "qualification TPM2 attestation key",
    )
    baseline_raw = tpm["baseline_pcrs"]
    if type(baseline_raw) is not list:
        _fail("qualification baseline PCRs are not a list")
    baseline = []
    for item in baseline_raw:
        parsed = _exact_mapping(
            item, {"index", "sha256"}, "qualification baseline PCR"
        )
        baseline.append(
            Nano3FixtureK230MonotonicAuthorityExpectedPcr(
                index=parsed["index"], sha256=parsed["sha256"]
            )
        )
    qualification = Nano3FixtureK230MonotonicAuthorityImageQualification(
        schema=top["schema"],
        qualification_id=top["qualification_id"],
        qualified_at_utc=top["qualified_at_utc"],
        image_profile_id=profile["image_profile_id"],
        image_profile_revision=profile["image_profile_revision"],
        authority_id=authority["authority_id"],
        journal_generation_id=authority["journal_generation_id"],
        authority_firmware_sha256=authority["firmware_sha256"],
        authority_firmware_evidence_sha256=(
            authority["firmware_evidence_sha256"]
        ),
        journal_storage_identity_sha256=(
            authority["journal_storage_identity_sha256"]
        ),
        journal_storage_evidence_sha256=(
            authority["journal_storage_evidence_sha256"]
        ),
        secure_boot_pk_sha256=secure_boot["pk_sha256"],
        secure_boot_kek_sha256=secure_boot["kek_sha256"],
        secure_boot_db_sha256=secure_boot["db_sha256"],
        secure_boot_enrollment_evidence_sha256=(
            secure_boot["enrollment_evidence_sha256"]
        ),
        authorized_uki_signing_certificate_sha256=(
            secure_boot["authorized_uki_signing_certificate_sha256"]
        ),
        authorized_pcr_signing_certificate_sha256=(
            secure_boot["authorized_pcr_signing_certificate_sha256"]
        ),
        tpm2_ak_name_hex=ak["name_hex"],
        tpm2_ak_public_key_spki_der=_hex_bytes(
            ak["public_key_spki_der_hex"],
            "qualified TPM attestation public key",
        ),
        tpm2_ak_key_id=ak["key_id"],
        tpm2_ak_evidence_sha256=ak["evidence_sha256"],
        baseline_pcrs=tuple(baseline),
        baseline_event_log_evidence_sha256=(
            tpm["baseline_event_log_evidence_sha256"]
        ),
    )
    validated = validate_nano3_fixture_k230_monotonic_authority_image_qualification(
        qualification
    )
    if (
        canonical_nano3_fixture_k230_monotonic_authority_image_qualification_bytes(
            validated
        )
        != qualification_bytes
    ):
        _fail("authority image qualification is not canonical")
    return validated


def compile_nano3_fixture_k230_monotonic_authority_image_profile(
    *,
    release_identity: Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity,
    qualification: Nano3FixtureK230MonotonicAuthorityImageQualification,
) -> Nano3FixtureK230MonotonicAuthorityImageProfile:
    identity = validate_nano3_fixture_k230_monotonic_authority_image_release_identity(
        release_identity
    )
    if identity.development:
        _fail("development authority image cannot compile a production profile")
    qualification = validate_nano3_fixture_k230_monotonic_authority_image_qualification(
        qualification
    )
    if (
        qualification.authorized_uki_signing_certificate_sha256
        != identity.secure_boot_signing_certificate_sha256
        or qualification.authorized_pcr_signing_certificate_sha256
        != identity.pcr_signing_certificate_sha256
    ):
        _fail("qualified signing certificate identities differ from the image build")
    profile = Nano3FixtureK230MonotonicAuthorityImageProfile(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_PROFILE_SCHEMA,
        image_profile_id=qualification.image_profile_id,
        image_profile_revision=qualification.image_profile_revision,
        authority_id=qualification.authority_id,
        journal_generation_id=qualification.journal_generation_id,
        authority_firmware_sha256=qualification.authority_firmware_sha256,
        authority_image_sha256=identity.authority_image_sha256,
        authority_boot_chain_sha256=identity.uki_sha256,
        journal_storage_identity_sha256=(
            qualification.journal_storage_identity_sha256
        ),
        physical_qualification_sha256=hashlib.sha256(
            canonical_nano3_fixture_k230_monotonic_authority_image_qualification_bytes(
                qualification
            )
        ).hexdigest(),
        image_model=identity.image_model,
        architecture=identity.architecture,
        uki_path=identity.uki_path,
        uki_sha256=identity.uki_sha256,
        systemd_stub_sha256=identity.systemd_stub_sha256,
        kernel_sha256=identity.kernel_sha256,
        initrd_sha256=identity.initrd_sha256,
        embedded_cmdline_sha256=identity.embedded_cmdline_sha256,
        rootfs_image_sha256=identity.rootfs_image_sha256,
        rootfs_verity_root_hash=identity.rootfs_verity_root_hash,
        rootfs_uuid=identity.rootfs_uuid,
        verity_hash_uuid=identity.verity_hash_uuid,
        secure_boot_pk_sha256=qualification.secure_boot_pk_sha256,
        secure_boot_kek_sha256=qualification.secure_boot_kek_sha256,
        secure_boot_db_sha256=qualification.secure_boot_db_sha256,
        tpm2_ak_handle=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AK_HANDLE,
        tpm2_ak_name_hex=qualification.tpm2_ak_name_hex,
        tpm2_ak_public_key_spki_der=qualification.tpm2_ak_public_key_spki_der,
        tpm2_ak_key_id=qualification.tpm2_ak_key_id,
        baseline_pcrs=qualification.baseline_pcrs,
        boot_phases=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOT_PHASES,
        package_event_domain=(
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_EVENT_DOMAIN
        ),
        storage_event_domain=(
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STORAGE_EVENT_DOMAIN
        ),
        tpm2_tools_version=identity.tpm2_tools_version,
        tpm2_quote_path=identity.tpm2_quote_path,
        tpm2_quote_sha256=identity.tpm2_quote_sha256,
        tpm2_checkquote_path=identity.tpm2_checkquote_path,
        tpm2_checkquote_sha256=identity.tpm2_checkquote_sha256,
    )
    return validate_nano3_fixture_k230_monotonic_authority_image_profile(profile)


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_IDENTITY_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_ID",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_VERSION",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ROOTFS_UUID",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SYSTEMD_STUB_SHA256",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_IDENTITY_MAX_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_MAX_BYTES",
    "Nano3FixtureK230MonotonicAuthorityImageReleaseError",
    "Nano3FixtureK230MonotonicAuthorityImageReleaseIdentity",
    "Nano3FixtureK230MonotonicAuthorityImageQualification",
    "validate_nano3_fixture_k230_monotonic_authority_image_release_identity",
    "canonical_nano3_fixture_k230_monotonic_authority_image_release_identity_bytes",
    "parse_nano3_fixture_k230_monotonic_authority_image_release_identity",
    "validate_nano3_fixture_k230_monotonic_authority_image_qualification",
    "canonical_nano3_fixture_k230_monotonic_authority_image_qualification_bytes",
    "parse_nano3_fixture_k230_monotonic_authority_image_qualification",
    "compile_nano3_fixture_k230_monotonic_authority_image_profile",
]
