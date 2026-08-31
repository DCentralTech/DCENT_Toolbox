# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Measured immutable-image contract for the independent Nano 3 authority.

The image digest names a pre-provisioning base image.  The signed authority
package is deliberately outside that digest: a generic measured bootstrap
verifies the package and materializes its payloads into volatile read-only
mounts.  It then extends the signed manifest digest into PCR 11 and the
journal storage identity into PCR 15.  This avoids an impossible image/package
self-hash while preserving a replayable measured-boot chain.

This module only validates deterministic policy.  It never reads a TPM,
accepts a quote as proof, writes media, or authorizes device contact.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field, fields
from typing import Mapping, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_PROFILE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-image-profile.v4"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_MODEL = (
    "x86_64-uefi-systemd-stub-uki-dm-verity.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_ARCHITECTURE = "x86_64"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MACHINE_ID = "7508ca8b4f1349999f1154f62c68f55e"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_KERNEL_VERSION = "6.12.101+deb13-amd64"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_UKI_PATH_PREFIX = (
    f"/EFI/Linux/{NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MACHINE_ID}-"
    f"{NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_KERNEL_VERSION}-"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AK_HANDLE = 0x81010002
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION = "5.8"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION = (0, 2, 4, 7, 11, 15)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOT_PHASES = (
    "enter-initrd",
    "leave-initrd",
    "sysinit",
    "ready",
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_EVENT_DOMAIN = (
    "dcent.nano3.authority.package-manifest.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STORAGE_EVENT_DOMAIN = (
    "dcent.nano3.authority.journal-storage.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_IMAGE_PROFILE_BYTES = 64 * 1024

_TOOL_PATHS = {
    "tpm2_quote": "/usr/bin/tpm2_quote",
    "tpm2_checkquote": "/usr/bin/tpm2_checkquote",
}


class Nano3FixtureK230MonotonicAuthorityImageProfileError(RuntimeError):
    """The measured authority image profile failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityExpectedPcr:
    index: int
    sha256: str


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityImageProfile:
    schema: str
    image_profile_id: str
    image_profile_revision: int
    authority_id: str
    journal_generation_id: str
    authority_firmware_sha256: str
    authority_image_sha256: str
    authority_boot_chain_sha256: str
    journal_storage_identity_sha256: str
    physical_qualification_sha256: str
    image_model: str
    architecture: str
    uki_path: str
    uki_sha256: str
    systemd_stub_sha256: str
    kernel_sha256: str
    initrd_sha256: str
    embedded_cmdline_sha256: str
    rootfs_image_sha256: str
    rootfs_verity_root_hash: str
    rootfs_uuid: str
    verity_hash_uuid: str
    secure_boot_pk_sha256: str
    secure_boot_kek_sha256: str
    secure_boot_db_sha256: str
    tpm2_ak_handle: int
    tpm2_ak_name_hex: str
    tpm2_ak_public_key_spki_der: bytes
    tpm2_ak_key_id: str
    baseline_pcrs: Tuple[Nano3FixtureK230MonotonicAuthorityExpectedPcr, ...]
    boot_phases: Tuple[str, ...]
    package_event_domain: str
    storage_event_domain: str
    tpm2_tools_version: str
    tpm2_quote_path: str
    tpm2_quote_sha256: str
    tpm2_checkquote_path: str
    tpm2_checkquote_sha256: str
    secure_boot_required: bool = field(default=True, init=False)
    signed_uki_required: bool = field(default=True, init=False)
    embedded_cmdline_required: bool = field(default=True, init=False)
    invocation_cmdline_ignored_required: bool = field(default=True, init=False)
    dm_verity_root_required: bool = field(default=True, init=False)
    read_only_rootfs_required: bool = field(default=True, init=False)
    tpm2_nonce_qualified_quote_required: bool = field(default=True, init=False)
    measured_event_log_replay_required: bool = field(default=True, init=False)
    package_signature_verified_before_launch_required: bool = field(default=True, init=False)
    package_materialized_to_volatile_read_only_mounts_required: bool = field(
        default=True, init=False
    )
    package_manifest_measured_after_baseline_required: bool = field(default=True, init=False)
    journal_storage_measured_after_baseline_required: bool = field(default=True, init=False)
    requalification_after_firmware_change_required: bool = field(default=True, init=False)
    image_built_proven: bool = field(default=False, init=False)
    secure_boot_proven: bool = field(default=False, init=False)
    measured_boot_proven: bool = field(default=False, init=False)
    rootfs_integrity_proven: bool = field(default=False, init=False)
    package_measurement_proven: bool = field(default=False, init=False)
    journal_storage_measurement_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


_FIELDS = frozenset(item.name for item in fields(Nano3FixtureK230MonotonicAuthorityImageProfile))
_REQUIREMENT_FIELDS = frozenset(name for name in _FIELDS if name.endswith("_required"))
_CLAIM_FIELDS = frozenset(
    name for name in _FIELDS if name.endswith("_proven") or name.startswith("authorizes_")
)


def _canonical(value: object) -> bytes:
    try:
        raw = (
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            + "\n"
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image profile cannot be canonicalized"
        ) from exc
    if len(raw) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_IMAGE_PROFILE_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image profile exceeds its byte bound"
        )
    return raw


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


def nano3_fixture_k230_monotonic_authority_uki_path(
    rootfs_verity_root_hash: object,
) -> str:
    """Return the exact systemd-style UKI path for one qualified root hash."""

    root_hash = _sha256(rootfs_verity_root_hash, "root filesystem verity root")
    return f"{NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_UKI_PATH_PREFIX}{root_hash}.efi"


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            f"{context} must be a UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _identifier(value: object, context: str) -> str:
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/@+-"
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or value[0] not in allowed[:62]
        or value[-1] not in allowed[:62]
        or any(character not in allowed for character in value)
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            f"{context} must be bounded ASCII"
        )
    return value


def _mapping(profile: Nano3FixtureK230MonotonicAuthorityImageProfile) -> dict[str, object]:
    return {
        "schema": profile.schema,
        "image_profile_id": profile.image_profile_id,
        "image_profile_revision": profile.image_profile_revision,
        "authority": {
            "authority_id": profile.authority_id,
            "journal_generation_id": profile.journal_generation_id,
            "firmware_sha256": profile.authority_firmware_sha256,
            "base_image_sha256": profile.authority_image_sha256,
            "boot_chain_sha256": profile.authority_boot_chain_sha256,
            "journal_storage_identity_sha256": profile.journal_storage_identity_sha256,
            "physical_qualification_sha256": profile.physical_qualification_sha256,
        },
        "image": {
            "model": profile.image_model,
            "architecture": profile.architecture,
            "base_image_semantics": "pre-provisioning-immutable-image",
            "deployment_materialization": "verified-package-to-volatile-read-only-mounts.v1",
        },
        "secure_boot": {
            "pk_sha256": profile.secure_boot_pk_sha256,
            "kek_sha256": profile.secure_boot_kek_sha256,
            "db_sha256": profile.secure_boot_db_sha256,
        },
        "unified_kernel_image": {
            "path": profile.uki_path,
            "sha256": profile.uki_sha256,
            "systemd_stub_sha256": profile.systemd_stub_sha256,
            "kernel_sha256": profile.kernel_sha256,
            "initrd_sha256": profile.initrd_sha256,
            "embedded_cmdline_sha256": profile.embedded_cmdline_sha256,
        },
        "rootfs": {
            "image_sha256": profile.rootfs_image_sha256,
            "verity_root_hash": profile.rootfs_verity_root_hash,
            "rootfs_uuid": profile.rootfs_uuid,
            "verity_hash_uuid": profile.verity_hash_uuid,
        },
        "tpm2_attestation": {
            "pcr_bank": "sha256",
            "baseline_semantics": "before-deployment-package-and-journal-storage-events",
            "baseline_pcrs": [
                {"index": item.index, "sha256": item.sha256}
                for item in profile.baseline_pcrs
            ],
            "boot_phases": list(profile.boot_phases),
            "package_event": {
                "domain": profile.package_event_domain,
                "pcr": 11,
                "payload": "signed-package-manifest-sha256",
            },
            "storage_event": {
                "domain": profile.storage_event_domain,
                "pcr": 15,
                "payload": "journal-storage-identity-sha256",
            },
            "attestation_key": {
                "algorithm": "ecc-nist-p256-sha256",
                "persistent_handle": f"0x{profile.tpm2_ak_handle:08x}",
                "name_hex": profile.tpm2_ak_name_hex,
                "public_key_spki_der_hex": profile.tpm2_ak_public_key_spki_der.hex(),
                "key_id": profile.tpm2_ak_key_id,
            },
            "tools": {
                "version": profile.tpm2_tools_version,
                "tpm2_quote": {
                    "path": profile.tpm2_quote_path,
                    "sha256": profile.tpm2_quote_sha256,
                },
                "tpm2_checkquote": {
                    "path": profile.tpm2_checkquote_path,
                    "sha256": profile.tpm2_checkquote_sha256,
                },
            },
        },
        "requirements": {
            name.removesuffix("_required"): getattr(profile, name)
            for name in sorted(_REQUIREMENT_FIELDS)
        },
        "claims": {name: getattr(profile, name) for name in sorted(_CLAIM_FIELDS)},
    }


def validate_nano3_fixture_k230_monotonic_authority_image_profile(
    profile: Nano3FixtureK230MonotonicAuthorityImageProfile,
) -> Nano3FixtureK230MonotonicAuthorityImageProfile:
    if type(profile) is not Nano3FixtureK230MonotonicAuthorityImageProfile:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "exact authority image profile is required"
        )
    if (
        profile.schema != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_PROFILE_SCHEMA
        or profile.image_model != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_MODEL
        or profile.architecture != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_ARCHITECTURE
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image schema, model, or architecture differs"
        )
    _uuid(profile.image_profile_id, "authority image profile ID")
    if type(profile.image_profile_revision) is not int or not 1 <= profile.image_profile_revision <= 0xFFFF:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image profile revision is invalid"
        )
    _identifier(profile.authority_id, "authority ID")
    _uuid(profile.journal_generation_id, "authority journal generation ID")
    for value, context in (
        (profile.authority_firmware_sha256, "authority firmware"),
        (profile.authority_image_sha256, "authority base image"),
        (profile.authority_boot_chain_sha256, "authority boot chain"),
        (profile.journal_storage_identity_sha256, "journal storage identity"),
        (profile.physical_qualification_sha256, "physical qualification"),
        (profile.uki_sha256, "UKI"),
        (profile.systemd_stub_sha256, "systemd stub"),
        (profile.kernel_sha256, "kernel"),
        (profile.initrd_sha256, "initrd"),
        (profile.embedded_cmdline_sha256, "embedded kernel command line"),
        (profile.rootfs_image_sha256, "root filesystem image"),
        (profile.rootfs_verity_root_hash, "root filesystem verity root"),
        (profile.secure_boot_pk_sha256, "Secure Boot PK"),
        (profile.secure_boot_kek_sha256, "Secure Boot KEK"),
        (profile.secure_boot_db_sha256, "Secure Boot db"),
        (profile.tpm2_quote_sha256, "tpm2_quote executable"),
        (profile.tpm2_checkquote_sha256, "tpm2_checkquote executable"),
    ):
        _sha256(value, context)
    if profile.uki_sha256 != profile.authority_boot_chain_sha256:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "UKI digest differs from the authority boot-chain identity"
        )
    if profile.uki_path != nano3_fixture_k230_monotonic_authority_uki_path(
        profile.rootfs_verity_root_hash
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "UKI path differs from the machine, kernel, and verity-root identity"
        )
    _uuid(profile.rootfs_uuid, "root filesystem UUID")
    _uuid(profile.verity_hash_uuid, "verity hash partition UUID")
    if profile.rootfs_uuid == profile.verity_hash_uuid:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "root filesystem and verity hash partition UUIDs must differ"
        )
    if profile.tpm2_ak_handle != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AK_HANDLE:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "TPM attestation key handle differs from the image contract"
        )
    if (
        type(profile.tpm2_ak_name_hex) is not str
        or len(profile.tpm2_ak_name_hex) != 68
        or not profile.tpm2_ak_name_hex.startswith("000b")
        or any(character not in "0123456789abcdef" for character in profile.tpm2_ak_name_hex)
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "TPM attestation key Name must be an exact sha256 TPM2B_NAME"
        )
    if type(profile.tpm2_ak_public_key_spki_der) is not bytes or not 1 <= len(profile.tpm2_ak_public_key_spki_der) <= 1024:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "TPM attestation public key DER is invalid"
        )
    try:
        public_key = serialization.load_der_public_key(profile.tpm2_ak_public_key_spki_der)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "TPM attestation public key DER is invalid"
        ) from exc
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "TPM attestation key must be an ECC NIST P-256 public key"
        )
    canonical_der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if canonical_der != profile.tpm2_ak_public_key_spki_der:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "TPM attestation public key is not canonical SPKI DER"
        )
    expected_key_id = "p256-spki-sha256:" + hashlib.sha256(canonical_der).hexdigest()
    if profile.tpm2_ak_key_id != expected_key_id:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "TPM attestation key ID differs from its public key"
        )
    if type(profile.baseline_pcrs) is not tuple or tuple(
        item.index for item in profile.baseline_pcrs
    ) != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "baseline PCR selection differs from the measured-image contract"
        )
    for item in profile.baseline_pcrs:
        if type(item) is not Nano3FixtureK230MonotonicAuthorityExpectedPcr:
            raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
                "baseline PCR item is not exact"
            )
        _sha256(item.sha256, f"baseline PCR {item.index}")
    if profile.boot_phases != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOT_PHASES:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "measured boot phases differ from the image contract"
        )
    if (
        profile.package_event_domain
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_EVENT_DOMAIN
        or profile.storage_event_domain
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STORAGE_EVENT_DOMAIN
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "post-baseline measurement domains differ"
        )
    for name, path, digest in (
        ("tpm2_quote", profile.tpm2_quote_path, profile.tpm2_quote_sha256),
        ("tpm2_checkquote", profile.tpm2_checkquote_path, profile.tpm2_checkquote_sha256),
    ):
        if path != _TOOL_PATHS[name]:
            raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
                f"{name} path differs from the image contract"
            )
        _sha256(digest, f"{name} executable")
    if (
        profile.tpm2_tools_version
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "tpm2-tools version differs from the security-qualified image contract"
        )
    if set(item.name for item in fields(profile)) != _FIELDS:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image profile fields differ"
        )
    if not all(getattr(profile, name) is True for name in _REQUIREMENT_FIELDS):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image requirements differ"
        )
    if any(getattr(profile, name) for name in _CLAIM_FIELDS):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image profile contains runtime claims"
        )
    return profile


def canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes(
    profile: Nano3FixtureK230MonotonicAuthorityImageProfile,
) -> bytes:
    return _canonical(
        _mapping(validate_nano3_fixture_k230_monotonic_authority_image_profile(profile))
    )


def _object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
                f"authority image profile contains duplicate field: {key}"
            )
        result[key] = value
    return result


def _exact_mapping(value: object, keys: set[str], context: str) -> Mapping[str, object]:
    if type(value) is not dict or set(value) != keys:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            f"authority image {context} fields differ"
        )
    return value


def _hex_bytes(value: object, context: str) -> bytes:
    if type(value) is not str or len(value) % 2 or not value:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            f"authority image {context} is not exact lowercase hex"
        )
    try:
        result = bytes.fromhex(value)
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            f"authority image {context} is not exact lowercase hex"
        ) from exc
    if result.hex() != value:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            f"authority image {context} is not exact lowercase hex"
        )
    return result


def parse_nano3_fixture_k230_monotonic_authority_image_profile(
    *,
    profile_bytes: bytes,
    expected_authority_id: str,
    expected_journal_generation_id: str,
) -> Nano3FixtureK230MonotonicAuthorityImageProfile:
    if (
        type(profile_bytes) is not bytes
        or not profile_bytes
        or len(profile_bytes) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_IMAGE_PROFILE_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image profile bytes are invalid or oversized"
        )
    try:
        raw = json.loads(profile_bytes.decode("ascii"), object_pairs_hook=_object_pairs)
    except Nano3FixtureK230MonotonicAuthorityImageProfileError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image profile is not valid bounded ASCII JSON"
        ) from exc
    top = _exact_mapping(
        raw,
        {
            "schema",
            "image_profile_id",
            "image_profile_revision",
            "authority",
            "image",
            "secure_boot",
            "unified_kernel_image",
            "rootfs",
            "tpm2_attestation",
            "requirements",
            "claims",
        },
        "top-level",
    )
    authority = _exact_mapping(
        top["authority"],
        {
            "authority_id",
            "journal_generation_id",
            "firmware_sha256",
            "base_image_sha256",
            "boot_chain_sha256",
            "journal_storage_identity_sha256",
            "physical_qualification_sha256",
        },
        "authority",
    )
    image = _exact_mapping(
        top["image"],
        {"model", "architecture", "base_image_semantics", "deployment_materialization"},
        "image",
    )
    if (
        image["base_image_semantics"] != "pre-provisioning-immutable-image"
        or image["deployment_materialization"]
        != "verified-package-to-volatile-read-only-mounts.v1"
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image/package composition semantics differ"
        )
    secure_boot = _exact_mapping(
        top["secure_boot"], {"pk_sha256", "kek_sha256", "db_sha256"}, "Secure Boot"
    )
    uki = _exact_mapping(
        top["unified_kernel_image"],
        {
            "path",
            "sha256",
            "systemd_stub_sha256",
            "kernel_sha256",
            "initrd_sha256",
            "embedded_cmdline_sha256",
        },
        "UKI",
    )
    rootfs = _exact_mapping(
        top["rootfs"],
        {"image_sha256", "verity_root_hash", "rootfs_uuid", "verity_hash_uuid"},
        "rootfs",
    )
    tpm = _exact_mapping(
        top["tpm2_attestation"],
        {
            "pcr_bank",
            "baseline_semantics",
            "baseline_pcrs",
            "boot_phases",
            "package_event",
            "storage_event",
            "attestation_key",
            "tools",
        },
        "TPM attestation",
    )
    if (
        tpm["pcr_bank"] != "sha256"
        or tpm["baseline_semantics"]
        != "before-deployment-package-and-journal-storage-events"
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image PCR bank or baseline semantics differ"
        )
    package_event = _exact_mapping(
        tpm["package_event"], {"domain", "pcr", "payload"}, "package event"
    )
    storage_event = _exact_mapping(
        tpm["storage_event"], {"domain", "pcr", "payload"}, "storage event"
    )
    if (
        package_event["pcr"] != 11
        or package_event["payload"] != "signed-package-manifest-sha256"
        or storage_event["pcr"] != 15
        or storage_event["payload"] != "journal-storage-identity-sha256"
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image post-baseline measurement event differs"
        )
    ak = _exact_mapping(
        tpm["attestation_key"],
        {"algorithm", "persistent_handle", "name_hex", "public_key_spki_der_hex", "key_id"},
        "attestation key",
    )
    if ak["algorithm"] != "ecc-nist-p256-sha256" or ak["persistent_handle"] != "0x81010002":
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image attestation key algorithm or handle differs"
        )
    tools = _exact_mapping(
        tpm["tools"], {"version", "tpm2_quote", "tpm2_checkquote"}, "tools"
    )
    quote = _exact_mapping(tools["tpm2_quote"], {"path", "sha256"}, "tpm2_quote")
    checkquote = _exact_mapping(
        tools["tpm2_checkquote"], {"path", "sha256"}, "tpm2_checkquote"
    )
    requirements = _exact_mapping(
        top["requirements"],
        {name.removesuffix("_required") for name in _REQUIREMENT_FIELDS},
        "requirements",
    )
    claims = _exact_mapping(top["claims"], set(_CLAIM_FIELDS), "claims")
    if any(value is not True for value in requirements.values()):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image requirements differ"
        )
    if any(value is not False for value in claims.values()):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image claims differ"
        )
    baseline_raw = tpm["baseline_pcrs"]
    if type(baseline_raw) is not list:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image baseline PCRs are not a list"
        )
    baseline = []
    for item in baseline_raw:
        parsed = _exact_mapping(item, {"index", "sha256"}, "baseline PCR")
        baseline.append(
            Nano3FixtureK230MonotonicAuthorityExpectedPcr(
                index=parsed["index"], sha256=parsed["sha256"]
            )
        )
    if type(tpm["boot_phases"]) is not list:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image boot phases are not a list"
        )
    profile = Nano3FixtureK230MonotonicAuthorityImageProfile(
        schema=top["schema"],
        image_profile_id=top["image_profile_id"],
        image_profile_revision=top["image_profile_revision"],
        authority_id=authority["authority_id"],
        journal_generation_id=authority["journal_generation_id"],
        authority_firmware_sha256=authority["firmware_sha256"],
        authority_image_sha256=authority["base_image_sha256"],
        authority_boot_chain_sha256=authority["boot_chain_sha256"],
        journal_storage_identity_sha256=authority["journal_storage_identity_sha256"],
        physical_qualification_sha256=authority["physical_qualification_sha256"],
        image_model=image["model"],
        architecture=image["architecture"],
        uki_path=uki["path"],
        uki_sha256=uki["sha256"],
        systemd_stub_sha256=uki["systemd_stub_sha256"],
        kernel_sha256=uki["kernel_sha256"],
        initrd_sha256=uki["initrd_sha256"],
        embedded_cmdline_sha256=uki["embedded_cmdline_sha256"],
        rootfs_image_sha256=rootfs["image_sha256"],
        rootfs_verity_root_hash=rootfs["verity_root_hash"],
        rootfs_uuid=rootfs["rootfs_uuid"],
        verity_hash_uuid=rootfs["verity_hash_uuid"],
        secure_boot_pk_sha256=secure_boot["pk_sha256"],
        secure_boot_kek_sha256=secure_boot["kek_sha256"],
        secure_boot_db_sha256=secure_boot["db_sha256"],
        tpm2_ak_handle=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AK_HANDLE,
        tpm2_ak_name_hex=ak["name_hex"],
        tpm2_ak_public_key_spki_der=_hex_bytes(
            ak["public_key_spki_der_hex"], "attestation public key"
        ),
        tpm2_ak_key_id=ak["key_id"],
        baseline_pcrs=tuple(baseline),
        boot_phases=tuple(tpm["boot_phases"]),
        package_event_domain=package_event["domain"],
        storage_event_domain=storage_event["domain"],
        tpm2_tools_version=tools["version"],
        tpm2_quote_path=quote["path"],
        tpm2_quote_sha256=quote["sha256"],
        tpm2_checkquote_path=checkquote["path"],
        tpm2_checkquote_sha256=checkquote["sha256"],
    )
    validated = validate_nano3_fixture_k230_monotonic_authority_image_profile(profile)
    if (
        validated.authority_id != expected_authority_id
        or validated.journal_generation_id != expected_journal_generation_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image profile differs from its pinned parent identities"
        )
    if _canonical(_mapping(validated)) != profile_bytes:
        raise Nano3FixtureK230MonotonicAuthorityImageProfileError(
            "authority image profile is not canonical"
        )
    return validated


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_PROFILE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_MODEL",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_ARCHITECTURE",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MACHINE_ID",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_KERNEL_VERSION",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_UKI_PATH_PREFIX",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AK_HANDLE",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_TOOLS_VERSION",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PCR_SELECTION",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOT_PHASES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_EVENT_DOMAIN",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STORAGE_EVENT_DOMAIN",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_IMAGE_PROFILE_BYTES",
    "Nano3FixtureK230MonotonicAuthorityImageProfileError",
    "Nano3FixtureK230MonotonicAuthorityExpectedPcr",
    "Nano3FixtureK230MonotonicAuthorityImageProfile",
    "nano3_fixture_k230_monotonic_authority_uki_path",
    "validate_nano3_fixture_k230_monotonic_authority_image_profile",
    "canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes",
    "parse_nano3_fixture_k230_monotonic_authority_image_profile",
]
