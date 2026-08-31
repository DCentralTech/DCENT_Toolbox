# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact production backend contract for the independent Nano 3 authority.

This profile deliberately selects one implementation: an Ed25519 key generated
inside a YubiHSM 2, a TPM 2.0 NV counter, and a linuxptp-disciplined PHC.  It
binds concrete device, object, executable, credential, and grandmaster
identities.  Parsing or validating a profile never opens those resources and is
not evidence that the named hardware exists or is correctly provisioned.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field, fields
from typing import Mapping, Tuple


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROFILE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-backend-profile.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROVIDER = "yubihsm2-tpm2-nv-linuxptp.v1"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_URL = "http://127.0.0.1:12345"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_PYTHON_VERSION = "3.1.2"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_AUTH_CREDENTIAL = (
    "yubihsm-asymmetric-auth-private-key"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AUTH_CREDENTIAL = "tpm2-nv-auth-value"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_DEVICE_PATH = "/dev/tpmrm0"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_DEVICE_PATH = "/dev/ptp0"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_UDS_PATH = "/run/ptp4l.nano3-authority"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BACKEND_PROFILE_BYTES = 64 * 1024

_TOOL_PATHS = {
    "tpm2_getcap": "/usr/bin/tpm2_getcap",
    "tpm2_nvreadpublic": "/usr/bin/tpm2_nvreadpublic",
    "tpm2_nvread": "/usr/bin/tpm2_nvread",
    "tpm2_nvincrement": "/usr/bin/tpm2_nvincrement",
    "pmc": "/usr/sbin/pmc",
}
_PTP_IDENTITY = re.compile(r"[0-9a-f]{6}\.[0-9a-f]{4}\.[0-9a-f]{6}")
_YUBIHSM_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+@ -]{0,39}")
_MAX_COUNTER = 0x7FFF_FFFF_FFFF_FFFF


class Nano3FixtureK230MonotonicAuthorityBackendProfileError(RuntimeError):
    """The selected production hardware profile failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityBackendProfile:
    schema: str
    provider: str
    authority_id: str
    journal_generation_id: str
    counter_resource_id: str
    signer_resource_id: str
    trusted_time_source_id: str
    authority_public_key: bytes
    yubihsm_connector_url: str
    yubihsm_python_package_version: str
    yubihsm_serial: int
    yubihsm_firmware_version: Tuple[int, int, int]
    yubihsm_device_public_key_spki_sha256: str
    yubihsm_authentication_key_id: int
    yubihsm_auth_private_key_spki_sha256: str
    yubihsm_signing_key_id: int
    yubihsm_signing_key_label: str
    yubihsm_signing_key_domains: int
    yubihsm_signing_key_sequence: int
    tpm2_device_path: str
    tpm2_tcti: str
    tpm2_manufacturer: int
    tpm2_firmware_version: int
    tpm2_properties_fixed_sha256: str
    tpm2_nv_index: int
    tpm2_nv_name_hex: str
    tpm2_nv_public_sha256: str
    tpm2_nv_auth_value_sha256: str
    tpm2_getcap_path: str
    tpm2_getcap_sha256: str
    tpm2_nvreadpublic_path: str
    tpm2_nvreadpublic_sha256: str
    tpm2_nvread_path: str
    tpm2_nvread_sha256: str
    tpm2_nvincrement_path: str
    tpm2_nvincrement_sha256: str
    ptp_device_path: str
    ptp_sysfs_identity_sha256: str
    ptp_clock_name: str
    ptp_domain_number: int
    ptp_grandmaster_identity: str
    ptp_uds_path: str
    ptp_time_source: int
    ptp_max_abs_master_offset_ns: int
    ptp_max_query_round_trip_ns: int
    ptp_max_uncertainty_ns: int
    pmc_path: str
    pmc_sha256: str
    asymmetric_hsm_authentication_required: bool = field(default=True, init=False)
    non_exportable_ed25519_key_required: bool = field(default=True, init=False)
    hsm_generated_key_origin_required: bool = field(default=True, init=False)
    tpm2_nv_counter_required: bool = field(default=True, init=False)
    tpm2_index_authentication_required: bool = field(default=True, init=False)
    exact_tool_identity_required: bool = field(default=True, init=False)
    exact_device_identity_required: bool = field(default=True, init=False)
    ptp_grandmaster_lock_required: bool = field(default=True, init=False)
    ptp_time_and_frequency_traceable_required: bool = field(default=True, init=False)
    system_wall_clock_forbidden: bool = field(default=True, init=False)
    hardware_provisioned_proven: bool = field(default=False, init=False)
    device_identity_proven: bool = field(default=False, init=False)
    key_custody_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


_FIELDS = frozenset(item.name for item in fields(Nano3FixtureK230MonotonicAuthorityBackendProfile))
_REQUIREMENT_FIELDS = frozenset(name for name in _FIELDS if name.endswith("_required")) | {
    "system_wall_clock_forbidden"
}
_CLAIM_FIELDS = frozenset(
    name
    for name in _FIELDS
    if name.endswith("_proven") or name.startswith("authorizes_")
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
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend profile cannot be canonicalized"
        ) from exc
    if len(raw) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BACKEND_PROFILE_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend profile exceeds its byte bound"
        )
    return raw


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            f"{context} must be a UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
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
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            f"{context} must be bounded ASCII"
        )
    return value


def _uint(value: object, *, minimum: int, maximum: int, context: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            f"{context} is outside its exact integer bound"
        )
    return value


def nano3_fixture_k230_monotonic_authority_backend_resource_ids(
    *,
    yubihsm_serial: int,
    yubihsm_signing_key_id: int,
    yubihsm_signing_key_sequence: int,
    tpm2_nv_index: int,
    tpm2_nv_name_hex: str,
    ptp_domain_number: int,
    ptp_grandmaster_identity: str,
) -> tuple[str, str, str]:
    """Derive the only resource names accepted by this backend version."""

    _uint(yubihsm_serial, minimum=1, maximum=0xFFFF_FFFF, context="YubiHSM serial")
    _uint(yubihsm_signing_key_id, minimum=1, maximum=0xFFFF, context="YubiHSM key ID")
    _uint(
        yubihsm_signing_key_sequence,
        minimum=0,
        maximum=0xFF,
        context="YubiHSM key sequence",
    )
    _uint(tpm2_nv_index, minimum=0x01000000, maximum=0x01FFFFFF, context="TPM NV index")
    if (
        type(tpm2_nv_name_hex) is not str
        or len(tpm2_nv_name_hex) != 68
        or not tpm2_nv_name_hex.startswith("000b")
        or any(character not in "0123456789abcdef" for character in tpm2_nv_name_hex)
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "TPM NV Name must be an exact sha256 TPM2B_NAME"
        )
    _uint(ptp_domain_number, minimum=0, maximum=127, context="PTP domain")
    if type(ptp_grandmaster_identity) is not str or _PTP_IDENTITY.fullmatch(
        ptp_grandmaster_identity
    ) is None:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "PTP grandmaster identity is not canonical"
        )
    return (
        f"tpm2-nv:0x{tpm2_nv_index:08x}:name:{tpm2_nv_name_hex}",
        (
            f"yubihsm2:{yubihsm_serial}:asymmetric-key:"
            f"0x{yubihsm_signing_key_id:04x}:sequence:{yubihsm_signing_key_sequence}"
        ),
        (
            f"ptp:domain:{ptp_domain_number}:grandmaster:"
            f"{ptp_grandmaster_identity}:phc:ptp0"
        ),
    )


def validate_nano3_fixture_k230_monotonic_authority_backend_profile(
    profile: Nano3FixtureK230MonotonicAuthorityBackendProfile,
) -> Nano3FixtureK230MonotonicAuthorityBackendProfile:
    if type(profile) is not Nano3FixtureK230MonotonicAuthorityBackendProfile:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "exact authority backend profile is required"
        )
    if (
        profile.schema != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROFILE_SCHEMA
        or profile.provider != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROVIDER
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend schema or provider differs"
        )
    _identifier(profile.authority_id, "authority ID")
    _uuid(profile.journal_generation_id, "authority journal generation ID")
    if type(profile.authority_public_key) is not bytes or len(profile.authority_public_key) != 32:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority public key must be exactly 32 immutable bytes"
        )
    if profile.yubihsm_connector_url != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_URL:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "YubiHSM connector must be the exact supervised loopback endpoint"
        )
    if (
        profile.yubihsm_python_package_version
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_PYTHON_VERSION
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "YubiHSM Python package version differs"
        )
    _uint(profile.yubihsm_serial, minimum=1, maximum=0xFFFF_FFFF, context="YubiHSM serial")
    if (
        type(profile.yubihsm_firmware_version) is not tuple
        or len(profile.yubihsm_firmware_version) != 3
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "YubiHSM firmware version must be an exact triple"
        )
    for component in profile.yubihsm_firmware_version:
        _uint(component, minimum=0, maximum=0xFF, context="YubiHSM firmware component")
    _sha256(profile.yubihsm_device_public_key_spki_sha256, "YubiHSM device public key")
    _sha256(profile.yubihsm_auth_private_key_spki_sha256, "YubiHSM operator auth key")
    for value, context in (
        (profile.yubihsm_authentication_key_id, "YubiHSM authentication key ID"),
        (profile.yubihsm_signing_key_id, "YubiHSM signing key ID"),
        (profile.yubihsm_signing_key_domains, "YubiHSM signing domains"),
    ):
        _uint(value, minimum=1, maximum=0xFFFF, context=context)
    _uint(
        profile.yubihsm_signing_key_sequence,
        minimum=0,
        maximum=0xFF,
        context="YubiHSM signing key sequence",
    )
    if type(profile.yubihsm_signing_key_label) is not str or _YUBIHSM_LABEL.fullmatch(
        profile.yubihsm_signing_key_label
    ) is None:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "YubiHSM signing key label is not exact bounded ASCII"
        )
    if (
        profile.tpm2_device_path != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_DEVICE_PATH
        or profile.tpm2_tcti != "device:/dev/tpmrm0"
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "TPM2 resource must use the exact resource-manager device"
        )
    _uint(profile.tpm2_manufacturer, minimum=1, maximum=0xFFFF_FFFF, context="TPM manufacturer")
    _uint(
        profile.tpm2_firmware_version,
        minimum=1,
        maximum=0xFFFF_FFFF_FFFF_FFFF,
        context="TPM firmware version",
    )
    _sha256(profile.tpm2_properties_fixed_sha256, "TPM fixed properties")
    _sha256(profile.tpm2_nv_public_sha256, "TPM NV public area")
    _sha256(profile.tpm2_nv_auth_value_sha256, "TPM NV auth value")
    expected_ids = nano3_fixture_k230_monotonic_authority_backend_resource_ids(
        yubihsm_serial=profile.yubihsm_serial,
        yubihsm_signing_key_id=profile.yubihsm_signing_key_id,
        yubihsm_signing_key_sequence=profile.yubihsm_signing_key_sequence,
        tpm2_nv_index=profile.tpm2_nv_index,
        tpm2_nv_name_hex=profile.tpm2_nv_name_hex,
        ptp_domain_number=profile.ptp_domain_number,
        ptp_grandmaster_identity=profile.ptp_grandmaster_identity,
    )
    if (
        profile.counter_resource_id,
        profile.signer_resource_id,
        profile.trusted_time_source_id,
    ) != expected_ids:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend resource IDs are not derived from the pinned hardware"
        )
    tools = (
        ("tpm2_getcap", profile.tpm2_getcap_path, profile.tpm2_getcap_sha256),
        (
            "tpm2_nvreadpublic",
            profile.tpm2_nvreadpublic_path,
            profile.tpm2_nvreadpublic_sha256,
        ),
        ("tpm2_nvread", profile.tpm2_nvread_path, profile.tpm2_nvread_sha256),
        (
            "tpm2_nvincrement",
            profile.tpm2_nvincrement_path,
            profile.tpm2_nvincrement_sha256,
        ),
        ("pmc", profile.pmc_path, profile.pmc_sha256),
    )
    for name, path, digest in tools:
        if path != _TOOL_PATHS[name]:
            raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
                f"{name} path differs from the image contract"
            )
        _sha256(digest, f"{name} executable")
    if (
        profile.ptp_device_path != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_DEVICE_PATH
        or profile.ptp_uds_path != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_UDS_PATH
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "PTP device or management socket differs from the image contract"
        )
    _sha256(profile.ptp_sysfs_identity_sha256, "PTP sysfs identity")
    if (
        type(profile.ptp_clock_name) is not str
        or not 1 <= len(profile.ptp_clock_name) <= 31
        or not profile.ptp_clock_name.isascii()
        or profile.ptp_clock_name != profile.ptp_clock_name.strip()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in profile.ptp_clock_name)
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "PTP clock name must be bounded visible ASCII"
        )
    if profile.ptp_time_source != 0x20:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "PTP grandmaster time source must be GNSS"
        )
    offset = _uint(
        profile.ptp_max_abs_master_offset_ns,
        minimum=1,
        maximum=25_000_000,
        context="PTP maximum master offset",
    )
    round_trip = _uint(
        profile.ptp_max_query_round_trip_ns,
        minimum=1,
        maximum=50_000_000,
        context="PTP maximum query round trip",
    )
    uncertainty = _uint(
        profile.ptp_max_uncertainty_ns,
        minimum=1,
        maximum=100_000_000,
        context="PTP maximum uncertainty",
    )
    if uncertainty < offset + round_trip:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "PTP uncertainty does not cover master offset and query round trip"
        )
    if set(item.name for item in fields(profile)) != _FIELDS:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend profile fields differ"
        )
    if not all(getattr(profile, name) is True for name in _REQUIREMENT_FIELDS):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend weakens a mandatory requirement"
        )
    if any(getattr(profile, name) for name in _CLAIM_FIELDS):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend profile contains runtime claims"
        )
    return profile


def _profile_mapping(
    profile: Nano3FixtureK230MonotonicAuthorityBackendProfile,
) -> dict[str, object]:
    return {
        "schema": profile.schema,
        "provider": profile.provider,
        "authority_id": profile.authority_id,
        "journal_generation_id": profile.journal_generation_id,
        "resources": {
            "counter_resource_id": profile.counter_resource_id,
            "signer_resource_id": profile.signer_resource_id,
            "trusted_time_source_id": profile.trusted_time_source_id,
        },
        "authority_public_key_hex": profile.authority_public_key.hex(),
        "yubihsm2": {
            "connector_url": profile.yubihsm_connector_url,
            "python_package_version": profile.yubihsm_python_package_version,
            "serial": profile.yubihsm_serial,
            "firmware_version": list(profile.yubihsm_firmware_version),
            "device_public_key_spki_sha256": profile.yubihsm_device_public_key_spki_sha256,
            "authentication": {
                "key_id": profile.yubihsm_authentication_key_id,
                "private_key_credential": (
                    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_AUTH_CREDENTIAL
                ),
                "private_key_spki_sha256": profile.yubihsm_auth_private_key_spki_sha256,
                "mode": "asymmetric-p256",
            },
            "signing_key": {
                "object_id": profile.yubihsm_signing_key_id,
                "label": profile.yubihsm_signing_key_label,
                "domains": profile.yubihsm_signing_key_domains,
                "sequence": profile.yubihsm_signing_key_sequence,
                "algorithm": "ed25519",
                "capabilities": ["sign-eddsa"],
                "origin": "generated",
                "public_key_hex": profile.authority_public_key.hex(),
            },
        },
        "tpm2": {
            "device_path": profile.tpm2_device_path,
            "tcti": profile.tpm2_tcti,
            "manufacturer": f"0x{profile.tpm2_manufacturer:08x}",
            "firmware_version": f"0x{profile.tpm2_firmware_version:016x}",
            "properties_fixed_sha256": profile.tpm2_properties_fixed_sha256,
            "nv_counter": {
                "index": f"0x{profile.tpm2_nv_index:08x}",
                "name_hex": profile.tpm2_nv_name_hex,
                "public_sha256": profile.tpm2_nv_public_sha256,
                "auth_value_credential": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AUTH_CREDENTIAL,
                "auth_value_sha256": profile.tpm2_nv_auth_value_sha256,
                "size_bytes": 8,
                "name_algorithm": "sha256",
                "type": "counter",
            },
            "tools": {
                "tpm2_getcap": {
                    "path": profile.tpm2_getcap_path,
                    "sha256": profile.tpm2_getcap_sha256,
                },
                "tpm2_nvreadpublic": {
                    "path": profile.tpm2_nvreadpublic_path,
                    "sha256": profile.tpm2_nvreadpublic_sha256,
                },
                "tpm2_nvread": {
                    "path": profile.tpm2_nvread_path,
                    "sha256": profile.tpm2_nvread_sha256,
                },
                "tpm2_nvincrement": {
                    "path": profile.tpm2_nvincrement_path,
                    "sha256": profile.tpm2_nvincrement_sha256,
                },
            },
        },
        "ptp": {
            "device_path": profile.ptp_device_path,
            "sysfs_identity_sha256": profile.ptp_sysfs_identity_sha256,
            "clock_name": profile.ptp_clock_name,
            "domain_number": profile.ptp_domain_number,
            "grandmaster_identity": profile.ptp_grandmaster_identity,
            "uds_path": profile.ptp_uds_path,
            "time_source": f"0x{profile.ptp_time_source:02x}",
            "max_abs_master_offset_ns": profile.ptp_max_abs_master_offset_ns,
            "max_query_round_trip_ns": profile.ptp_max_query_round_trip_ns,
            "max_uncertainty_ns": profile.ptp_max_uncertainty_ns,
            "pmc": {"path": profile.pmc_path, "sha256": profile.pmc_sha256},
        },
        "requirements": {
            "asymmetric_hsm_authentication": profile.asymmetric_hsm_authentication_required,
            "non_exportable_ed25519_key": profile.non_exportable_ed25519_key_required,
            "hsm_generated_key_origin": profile.hsm_generated_key_origin_required,
            "tpm2_nv_counter": profile.tpm2_nv_counter_required,
            "tpm2_index_authentication": profile.tpm2_index_authentication_required,
            "exact_tool_identity": profile.exact_tool_identity_required,
            "exact_device_identity": profile.exact_device_identity_required,
            "ptp_grandmaster_lock": profile.ptp_grandmaster_lock_required,
            "ptp_time_and_frequency_traceable": (
                profile.ptp_time_and_frequency_traceable_required
            ),
            "system_wall_clock_forbidden": profile.system_wall_clock_forbidden,
        },
        "claims": {
            "hardware_provisioned_proven": profile.hardware_provisioned_proven,
            "device_identity_proven": profile.device_identity_proven,
            "key_custody_proven": profile.key_custody_proven,
            "trusted_time_proven": profile.trusted_time_proven,
            "authorizes_device_contact": profile.authorizes_device_contact,
            "authorizes_mutation": profile.authorizes_mutation,
        },
    }


def canonical_nano3_fixture_k230_monotonic_authority_backend_profile_bytes(
    profile: Nano3FixtureK230MonotonicAuthorityBackendProfile,
) -> bytes:
    return _canonical(
        _profile_mapping(validate_nano3_fixture_k230_monotonic_authority_backend_profile(profile))
    )


def _pairs(values: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in values:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
                "authority backend profile contains a duplicate key"
            )
        result[key] = value
    return result


def _mapping(value: object, context: str) -> Mapping[str, object]:
    if type(value) is not dict:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            f"{context} must be an exact object"
        )
    return value


def _keys(value: Mapping[str, object], expected: set[str], context: str) -> None:
    if set(value) != expected:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            f"{context} fields differ"
        )


def _hex_integer(value: object, width: int, context: str) -> int:
    if (
        type(value) is not str
        or len(value) != width + 2
        or not value.startswith("0x")
        or any(character not in "0123456789abcdef" for character in value[2:])
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            f"{context} is not a canonical hexadecimal integer"
        )
    return int(value, 16)


def parse_nano3_fixture_k230_monotonic_authority_backend_profile(
    *,
    profile_bytes: bytes,
    expected_authority_id: str,
    expected_journal_generation_id: str,
    expected_authority_public_key: bytes,
) -> Nano3FixtureK230MonotonicAuthorityBackendProfile:
    """Parse canonical bytes while pinning all parent-package identities."""

    if (
        type(profile_bytes) is not bytes
        or not 0 < len(profile_bytes) <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BACKEND_PROFILE_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend profile bytes are invalid or oversized"
        )
    try:
        value = json.loads(profile_bytes.decode("ascii"), object_pairs_hook=_pairs)
    except Nano3FixtureK230MonotonicAuthorityBackendProfileError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend profile is invalid JSON"
        ) from exc
    root = _mapping(value, "authority backend profile")
    if _canonical(root) != profile_bytes:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend profile is not canonical ASCII JSON"
        )
    _keys(
        root,
        {
            "schema",
            "provider",
            "authority_id",
            "journal_generation_id",
            "resources",
            "authority_public_key_hex",
            "yubihsm2",
            "tpm2",
            "ptp",
            "requirements",
            "claims",
        },
        "authority backend profile",
    )
    resources = _mapping(root["resources"], "authority backend resources")
    yh = _mapping(root["yubihsm2"], "YubiHSM profile")
    yh_auth = _mapping(yh.get("authentication"), "YubiHSM authentication")
    yh_sign = _mapping(yh.get("signing_key"), "YubiHSM signing key")
    tpm = _mapping(root["tpm2"], "TPM2 profile")
    nv = _mapping(tpm.get("nv_counter"), "TPM2 NV counter")
    tools = _mapping(tpm.get("tools"), "TPM2 tools")
    ptp = _mapping(root["ptp"], "PTP profile")
    pmc = _mapping(ptp.get("pmc"), "PMC tool")
    requirements = _mapping(root["requirements"], "authority backend requirements")
    claims = _mapping(root["claims"], "authority backend claims")
    _keys(resources, {"counter_resource_id", "signer_resource_id", "trusted_time_source_id"}, "backend resources")
    _keys(
        yh,
        {
            "connector_url",
            "python_package_version",
            "serial",
            "firmware_version",
            "device_public_key_spki_sha256",
            "authentication",
            "signing_key",
        },
        "YubiHSM profile",
    )
    _keys(
        yh_auth,
        {"key_id", "private_key_credential", "private_key_spki_sha256", "mode"},
        "YubiHSM authentication",
    )
    _keys(
        yh_sign,
        {
            "object_id",
            "label",
            "domains",
            "sequence",
            "algorithm",
            "capabilities",
            "origin",
            "public_key_hex",
        },
        "YubiHSM signing key",
    )
    _keys(
        tpm,
        {
            "device_path",
            "tcti",
            "manufacturer",
            "firmware_version",
            "properties_fixed_sha256",
            "nv_counter",
            "tools",
        },
        "TPM2 profile",
    )
    _keys(
        nv,
        {
            "index",
            "name_hex",
            "public_sha256",
            "auth_value_credential",
            "auth_value_sha256",
            "size_bytes",
            "name_algorithm",
            "type",
        },
        "TPM2 NV counter",
    )
    _keys(tools, {"tpm2_getcap", "tpm2_nvreadpublic", "tpm2_nvread", "tpm2_nvincrement"}, "TPM2 tools")
    for tool_name in tools:
        _keys(_mapping(tools[tool_name], tool_name), {"path", "sha256"}, tool_name)
    _keys(
        ptp,
        {
            "device_path",
            "sysfs_identity_sha256",
            "clock_name",
            "domain_number",
            "grandmaster_identity",
            "uds_path",
            "time_source",
            "max_abs_master_offset_ns",
            "max_query_round_trip_ns",
            "max_uncertainty_ns",
            "pmc",
        },
        "PTP profile",
    )
    required_names = {
        "asymmetric_hsm_authentication",
        "non_exportable_ed25519_key",
        "hsm_generated_key_origin",
        "tpm2_nv_counter",
        "tpm2_index_authentication",
        "exact_tool_identity",
        "exact_device_identity",
        "ptp_grandmaster_lock",
        "ptp_time_and_frequency_traceable",
        "system_wall_clock_forbidden",
    }
    claim_names = {
        "hardware_provisioned_proven",
        "device_identity_proven",
        "key_custody_proven",
        "trusted_time_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
    }
    _keys(requirements, required_names, "authority backend requirements")
    _keys(claims, claim_names, "authority backend claims")
    if any(requirements[name] is not True for name in required_names) or any(
        claims[name] is not False for name in claim_names
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend requirements or claims differ"
        )
    authority_hex = root["authority_public_key_hex"]
    if type(authority_hex) is not str or len(authority_hex) != 64:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend public key is not canonical"
        )
    try:
        authority_public_key = bytes.fromhex(authority_hex)
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend public key is not hexadecimal"
        ) from exc
    if (
        authority_public_key.hex() != authority_hex
        or authority_public_key != expected_authority_public_key
        or root["authority_id"] != expected_authority_id
        or root["journal_generation_id"] != expected_journal_generation_id
        or yh_sign["public_key_hex"] != authority_hex
        or yh_auth["private_key_credential"]
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_AUTH_CREDENTIAL
        or yh_auth["mode"] != "asymmetric-p256"
        or yh_sign["algorithm"] != "ed25519"
        or yh_sign["capabilities"] != ["sign-eddsa"]
        or yh_sign["origin"] != "generated"
        or nv["auth_value_credential"]
        != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AUTH_CREDENTIAL
        or nv["size_bytes"] != 8
        or nv["name_algorithm"] != "sha256"
        or nv["type"] != "counter"
    ):
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "authority backend parent, algorithm, or credential identity differs"
        )
    firmware = yh["firmware_version"]
    if type(firmware) is not list or len(firmware) != 3:
        raise Nano3FixtureK230MonotonicAuthorityBackendProfileError(
            "YubiHSM firmware version is not an exact array"
        )
    profile = Nano3FixtureK230MonotonicAuthorityBackendProfile(
        schema=root["schema"],
        provider=root["provider"],
        authority_id=root["authority_id"],
        journal_generation_id=root["journal_generation_id"],
        counter_resource_id=resources["counter_resource_id"],
        signer_resource_id=resources["signer_resource_id"],
        trusted_time_source_id=resources["trusted_time_source_id"],
        authority_public_key=authority_public_key,
        yubihsm_connector_url=yh["connector_url"],
        yubihsm_python_package_version=yh["python_package_version"],
        yubihsm_serial=yh["serial"],
        yubihsm_firmware_version=tuple(firmware),
        yubihsm_device_public_key_spki_sha256=yh["device_public_key_spki_sha256"],
        yubihsm_authentication_key_id=yh_auth["key_id"],
        yubihsm_auth_private_key_spki_sha256=yh_auth["private_key_spki_sha256"],
        yubihsm_signing_key_id=yh_sign["object_id"],
        yubihsm_signing_key_label=yh_sign["label"],
        yubihsm_signing_key_domains=yh_sign["domains"],
        yubihsm_signing_key_sequence=yh_sign["sequence"],
        tpm2_device_path=tpm["device_path"],
        tpm2_tcti=tpm["tcti"],
        tpm2_manufacturer=_hex_integer(tpm["manufacturer"], 8, "TPM manufacturer"),
        tpm2_firmware_version=_hex_integer(tpm["firmware_version"], 16, "TPM firmware version"),
        tpm2_properties_fixed_sha256=tpm["properties_fixed_sha256"],
        tpm2_nv_index=_hex_integer(nv["index"], 8, "TPM NV index"),
        tpm2_nv_name_hex=nv["name_hex"],
        tpm2_nv_public_sha256=nv["public_sha256"],
        tpm2_nv_auth_value_sha256=nv["auth_value_sha256"],
        tpm2_getcap_path=tools["tpm2_getcap"]["path"],
        tpm2_getcap_sha256=tools["tpm2_getcap"]["sha256"],
        tpm2_nvreadpublic_path=tools["tpm2_nvreadpublic"]["path"],
        tpm2_nvreadpublic_sha256=tools["tpm2_nvreadpublic"]["sha256"],
        tpm2_nvread_path=tools["tpm2_nvread"]["path"],
        tpm2_nvread_sha256=tools["tpm2_nvread"]["sha256"],
        tpm2_nvincrement_path=tools["tpm2_nvincrement"]["path"],
        tpm2_nvincrement_sha256=tools["tpm2_nvincrement"]["sha256"],
        ptp_device_path=ptp["device_path"],
        ptp_sysfs_identity_sha256=ptp["sysfs_identity_sha256"],
        ptp_clock_name=ptp["clock_name"],
        ptp_domain_number=ptp["domain_number"],
        ptp_grandmaster_identity=ptp["grandmaster_identity"],
        ptp_uds_path=ptp["uds_path"],
        ptp_time_source=_hex_integer(ptp["time_source"], 2, "PTP time source"),
        ptp_max_abs_master_offset_ns=ptp["max_abs_master_offset_ns"],
        ptp_max_query_round_trip_ns=ptp["max_query_round_trip_ns"],
        ptp_max_uncertainty_ns=ptp["max_uncertainty_ns"],
        pmc_path=pmc["path"],
        pmc_sha256=pmc["sha256"],
    )
    return validate_nano3_fixture_k230_monotonic_authority_backend_profile(profile)


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROFILE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROVIDER",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_URL",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_PYTHON_VERSION",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_AUTH_CREDENTIAL",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AUTH_CREDENTIAL",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_DEVICE_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_DEVICE_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_UDS_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BACKEND_PROFILE_BYTES",
    "Nano3FixtureK230MonotonicAuthorityBackendProfileError",
    "Nano3FixtureK230MonotonicAuthorityBackendProfile",
    "nano3_fixture_k230_monotonic_authority_backend_resource_ids",
    "validate_nano3_fixture_k230_monotonic_authority_backend_profile",
    "canonical_nano3_fixture_k230_monotonic_authority_backend_profile_bytes",
    "parse_nano3_fixture_k230_monotonic_authority_backend_profile",
]
