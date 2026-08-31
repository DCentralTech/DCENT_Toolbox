# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Startup verification for package-v7 systemd encrypted credentials.

The runtime reads the external deployment trust pin and private TLS keys only
from the fixed systemd credential directory.  It reverifies the canonical
package archive, every installed public artifact, certificate purpose/time,
and private-key/public-certificate matches before returning paths.  It never
extracts the archive, binds a listener, opens a device, or claims key custody.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_backend_profile import (
    Nano3FixtureK230MonotonicAuthorityBackendProfileError,
    parse_nano3_fixture_k230_monotonic_authority_backend_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_ARTIFACT_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES,
    Nano3FixtureK230MonotonicAuthorityLoadedPackage,
    Nano3FixtureK230MonotonicAuthorityPackageError,
    load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH = (
    "/usr/share/dcent/nano3-k230-monotonic-authority-package.ustar"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_UNIT = "dcent-nano3-k230-monotonic-authority.service"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_DIRECTORY = (
    f"/run/credentials/{NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_UNIT}"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES = {
    "deployment_trust_pin": "deployment-trust-pin",
    "server_private_key": "authority-server-private-key",
    "audit_client_private_key": "audit-client-private-key",
    "yubihsm_auth_private_key": "yubihsm-asymmetric-auth-private-key",
    "tpm2_nv_auth_value": "tpm2-nv-auth-value",
}

_MAX_PRIVATE_KEY_BYTES = 16 * 1024


class Nano3FixtureK230MonotonicAuthorityCredentialError(RuntimeError):
    """Authority credential delivery or installed identity failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityCredentials:
    loaded_package: Nano3FixtureK230MonotonicAuthorityLoadedPackage
    filesystem_root: Path
    package_archive_path: Path
    credential_directory: Path
    deployment_trust_pin_path: Path
    server_private_key_path: Path
    audit_client_private_key_path: Path
    yubihsm_auth_private_key_path: Path
    tpm2_nv_auth_value_path: Path
    ca_bundle_path: Path
    server_certificate_path: Path
    audit_ca_bundle_path: Path
    audit_client_certificate_path: Path
    installed_artifact_paths: tuple[tuple[str, Path], ...]
    package_archive_sha256: str
    external_trust_pin_verified: bool = field(default=True, init=False)
    installed_artifacts_verified: bool = field(default=True, init=False)
    credential_files_verified: bool = field(default=True, init=False)
    server_key_match_verified: bool = field(default=True, init=False)
    audit_client_key_match_verified: bool = field(default=True, init=False)
    yubihsm_auth_key_match_verified: bool = field(default=True, init=False)
    tpm2_nv_auth_value_match_verified: bool = field(default=True, init=False)
    credentials_provisioned_on_target: bool = field(default=False, init=False)
    tpm2_or_host_bound_encryption_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    installed_image_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _root(root: Path) -> Path:
    if (
        not isinstance(root, Path)
        or not root.is_absolute()
        or root.is_symlink()
        or not root.is_dir()
    ):
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "authority credential filesystem root must be an absolute real directory"
        )
    return root


def _mapped(root: Path, path: str) -> Path:
    pure = PurePosixPath(path)
    if not pure.is_absolute() or ".." in pure.parts:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "authority installed path is not canonical absolute POSIX"
        )
    result = root.joinpath(*pure.parts[1:])
    cursor = result.parent
    while cursor != root:
        if cursor.is_symlink():
            raise Nano3FixtureK230MonotonicAuthorityCredentialError(
                "authority installed path crosses a symlink"
            )
        cursor = cursor.parent
    return result


def _read_regular(
    path: Path,
    *,
    context: str,
    maximum: int,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
    expected_mode: int | None = None,
    private: bool = False,
) -> bytes:
    if path.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(f"{context} must not be a symlink")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            f"{context} cannot be opened: {exc}"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or not 0 < metadata.st_size <= maximum
            or (expected_size is not None and metadata.st_size != expected_size)
        ):
            raise Nano3FixtureK230MonotonicAuthorityCredentialError(f"{context} metadata differs")
        if os.name != "nt":
            mode = stat.S_IMODE(metadata.st_mode)
            if expected_mode is not None and mode != expected_mode:
                raise Nano3FixtureK230MonotonicAuthorityCredentialError(f"{context} mode differs")
            if private and mode & 0o077:
                raise Nano3FixtureK230MonotonicAuthorityCredentialError(
                    f"{context} is accessible by group or other users"
                )
        chunks: list[bytes] = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise Nano3FixtureK230MonotonicAuthorityCredentialError(f"{context} is truncated")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise Nano3FixtureK230MonotonicAuthorityCredentialError(
                f"{context} changed while reading"
            )
        raw = b"".join(chunks)
    finally:
        os.close(descriptor)
    if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(f"{context} hash differs")
    return raw


def _certificate(
    raw: bytes,
    *,
    context: str,
    usage: ObjectIdentifier,
    issued_at_utc: int,
) -> x509.Certificate:
    try:
        certificate = x509.load_pem_x509_certificate(raw)
        extended = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except (ValueError, x509.ExtensionNotFound) as exc:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            f"{context} is not an exact purpose-bound PEM certificate: {exc}"
        ) from exc
    issued = datetime.fromtimestamp(issued_at_utc, tz=timezone.utc)
    if usage not in extended or not certificate.not_valid_before_utc <= issued < (
        certificate.not_valid_after_utc
    ):
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            f"{context} purpose or package-time validity differs"
        )
    return certificate


def _key_matches_certificate(
    *,
    private_key_bytes: bytes,
    certificate: x509.Certificate,
    context: str,
) -> None:
    try:
        private_key = serialization.load_pem_private_key(private_key_bytes, password=None)
        private_public = private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        certificate_public = certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (TypeError, ValueError, AttributeError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            f"{context} private key cannot be parsed: {exc}"
        ) from exc
    if private_public != certificate_public:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            f"{context} private key differs from its signed certificate"
        )


def _p256_private_key_spki_sha256(private_key_bytes: bytes) -> str:
    try:
        private_key = serialization.load_pem_private_key(private_key_bytes, password=None)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "YubiHSM asymmetric-auth private key cannot be parsed"
        ) from exc
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(
        private_key.curve, ec.SECP256R1
    ):
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "YubiHSM asymmetric-auth private key must be P-256"
        )
    public = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(public).hexdigest()


def load_nano3_fixture_k230_monotonic_authority_credentials(
    *,
    filesystem_root: Path,
) -> Nano3FixtureK230MonotonicAuthorityCredentials:
    """Load the exact rooted production paths and fail closed before startup."""

    root = _root(filesystem_root)
    archive_path = _mapped(root, NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH)
    credential_directory = _mapped(
        root,
        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_DIRECTORY,
    )
    if credential_directory.is_symlink() or not credential_directory.is_dir():
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "authority systemd credential directory must be a real directory"
        )
    names = NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES
    if {item.name for item in credential_directory.iterdir()} != set(names.values()):
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "authority systemd credential set has unknown or missing entries"
        )
    trust_pin_path = credential_directory / names["deployment_trust_pin"]
    server_key_path = credential_directory / names["server_private_key"]
    audit_key_path = credential_directory / names["audit_client_private_key"]
    yubihsm_auth_key_path = credential_directory / names["yubihsm_auth_private_key"]
    tpm2_nv_auth_path = credential_directory / names["tpm2_nv_auth_value"]
    trust_pin = _read_regular(
        trust_pin_path,
        context="authority deployment trust-pin credential",
        maximum=32,
        expected_size=32,
        private=True,
    )
    package_bytes = _read_regular(
        archive_path,
        context="authority package archive",
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES,
    )
    if b"PRIVATE KEY" in package_bytes:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "authority package archive contains private-key material"
        )
    try:
        loaded = load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=trust_pin,
        )
    except Nano3FixtureK230MonotonicAuthorityPackageError as exc:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            f"authority credential package failed closed: {exc}"
        ) from exc
    payloads = dict(loaded.package.payloads)
    authority = loaded.bootstrap.controller_deployment.profile.monotonic_authority
    try:
        hardware_backend = parse_nano3_fixture_k230_monotonic_authority_backend_profile(
            profile_bytes=payloads["hardware_adapter_config"],
            expected_authority_id=authority.authority_id,
            expected_journal_generation_id=(
                loaded.bootstrap.controller_deployment.profile.journal_generation_id
            ),
            expected_authority_public_key=authority.authority_public_key,
        )
    except Nano3FixtureK230MonotonicAuthorityBackendProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            f"authority credential hardware backend failed closed: {exc}"
        ) from exc
    artifact_paths: dict[str, Path] = {}
    for artifact in loaded.package.envelope.profile.artifacts:
        installed = _mapped(root, artifact.install_path)
        raw = _read_regular(
            installed,
            context=f"authority installed {artifact.purpose}",
            maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_ARTIFACT_BYTES,
            expected_size=artifact.size_bytes,
            expected_sha256=artifact.sha256,
            expected_mode=artifact.mode,
        )
        if raw != payloads[artifact.purpose]:
            raise Nano3FixtureK230MonotonicAuthorityCredentialError(
                f"authority installed {artifact.purpose} differs from package bytes"
            )
        artifact_paths[artifact.purpose] = installed
    server_key = _read_regular(
        server_key_path,
        context="authority server private-key credential",
        maximum=_MAX_PRIVATE_KEY_BYTES,
        private=True,
    )
    audit_key = _read_regular(
        audit_key_path,
        context="authority audit-client private-key credential",
        maximum=_MAX_PRIVATE_KEY_BYTES,
        private=True,
    )
    yubihsm_auth_key = _read_regular(
        yubihsm_auth_key_path,
        context="YubiHSM asymmetric-auth private-key credential",
        maximum=_MAX_PRIVATE_KEY_BYTES,
        private=True,
    )
    tpm2_nv_auth_value = _read_regular(
        tpm2_nv_auth_path,
        context="TPM2 NV auth-value credential",
        maximum=32,
        expected_size=32,
        private=True,
    )
    if (
        _p256_private_key_spki_sha256(yubihsm_auth_key)
        != hardware_backend.yubihsm_auth_private_key_spki_sha256
    ):
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "YubiHSM asymmetric-auth private key differs from the signed public key"
        )
    if (
        hashlib.sha256(tpm2_nv_auth_value).hexdigest()
        != hardware_backend.tpm2_nv_auth_value_sha256
    ):
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "TPM2 NV auth-value differs from the signed digest"
        )
    profile = loaded.package.envelope.profile
    server_certificate = _certificate(
        payloads["server_certificate"],
        context="authority server certificate",
        usage=ExtendedKeyUsageOID.SERVER_AUTH,
        issued_at_utc=profile.issued_at_utc,
    )
    audit_certificate = _certificate(
        payloads["audit_client_certificate"],
        context="authority audit-client certificate",
        usage=ExtendedKeyUsageOID.CLIENT_AUTH,
        issued_at_utc=profile.issued_at_utc,
    )
    endpoint_host = urlsplit(
        loaded.bootstrap.controller_deployment.profile.monotonic_authority.endpoint_url
    ).hostname
    try:
        names_extension = server_certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound as exc:
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "authority server certificate lacks a subject alternative name"
        ) from exc
    if endpoint_host is None or endpoint_host not in names_extension.get_values_for_type(
        x509.DNSName
    ):
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "authority server certificate does not name the signed endpoint"
        )
    server_spki = server_certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if (
        hashlib.sha256(server_spki).hexdigest()
        != loaded.bootstrap.controller_deployment.profile.monotonic_authority.tls_server_spki_sha256
    ):
        raise Nano3FixtureK230MonotonicAuthorityCredentialError(
            "authority server certificate differs from the signed server SPKI"
        )
    _key_matches_certificate(
        private_key_bytes=server_key,
        certificate=server_certificate,
        context="authority server",
    )
    _key_matches_certificate(
        private_key_bytes=audit_key,
        certificate=audit_certificate,
        context="authority audit client",
    )
    return Nano3FixtureK230MonotonicAuthorityCredentials(
        loaded_package=loaded,
        filesystem_root=root,
        package_archive_path=archive_path,
        credential_directory=credential_directory,
        deployment_trust_pin_path=trust_pin_path,
        server_private_key_path=server_key_path,
        audit_client_private_key_path=audit_key_path,
        yubihsm_auth_private_key_path=yubihsm_auth_key_path,
        tpm2_nv_auth_value_path=tpm2_nv_auth_path,
        ca_bundle_path=artifact_paths["ca_bundle"],
        server_certificate_path=artifact_paths["server_certificate"],
        audit_ca_bundle_path=artifact_paths["audit_ca_bundle"],
        audit_client_certificate_path=artifact_paths["audit_client_certificate"],
        installed_artifact_paths=tuple(sorted(artifact_paths.items())),
        package_archive_sha256=hashlib.sha256(package_bytes).hexdigest(),
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_UNIT",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_DIRECTORY",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES",
    "Nano3FixtureK230MonotonicAuthorityCredentialError",
    "Nano3FixtureK230MonotonicAuthorityCredentials",
    "load_nano3_fixture_k230_monotonic_authority_credentials",
]
