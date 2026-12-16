# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import os
import runpy
from pathlib import Path, PurePosixPath

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_credentials as credentials


_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_package_case = _PACKAGE_TEST["_case"]


def _material():
    not_before = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
    not_after = datetime.datetime(2035, 1, 1, tzinfo=datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DCENT Authority Test CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    def issue(common_name: str, usage, *, dns: str | None = None, ip: str | None = None):
        key = ec.generate_private_key(ec.SECP256R1())
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=None,
                    decipher_only=None,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
        )
        alternatives = []
        if dns is not None:
            alternatives.append(x509.DNSName(dns))
        if ip is not None:
            alternatives.append(x509.IPAddress(ipaddress.ip_address(ip)))
        if alternatives:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(alternatives), critical=False
            )
        return key, builder.sign(ca_key, hashes.SHA256())

    server_key, server_certificate = issue(
        "counter-1.production.dcent.test",
        ExtendedKeyUsageOID.SERVER_AUTH,
        dns="counter-1.production.dcent.test",
    )
    audit_client_key, audit_client_certificate = issue(
        "nano3-authority-audit-client",
        ExtendedKeyUsageOID.CLIENT_AUTH,
    )
    audit_server_key, audit_server_certificate = issue(
        "10.41.0.2",
        ExtendedKeyUsageOID.SERVER_AUTH,
        ip="10.41.0.2",
    )
    yubihsm_auth_key = ec.generate_private_key(ec.SECP256R1())
    tpm2_nv_auth_value = b"tpm2-nv-authority-auth-value-01!"
    assert len(tpm2_nv_auth_value) == 32

    def private_bytes(key) -> bytes:
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def certificate_bytes(certificate) -> bytes:
        return certificate.public_bytes(serialization.Encoding.PEM)

    audit_server_spki = audit_server_certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    yubihsm_auth_spki = yubihsm_auth_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return {
        "ca": certificate_bytes(ca),
        "server_certificate": certificate_bytes(server_certificate),
        "server_key": private_bytes(server_key),
        "audit_client_certificate": certificate_bytes(audit_client_certificate),
        "audit_client_key": private_bytes(audit_client_key),
        "audit_server_certificate": certificate_bytes(audit_server_certificate),
        "audit_server_key": private_bytes(audit_server_key),
        "audit_server_spki_sha256": hashlib.sha256(audit_server_spki).hexdigest(),
        "yubihsm_auth_key": private_bytes(yubihsm_auth_key),
        "yubihsm_auth_spki_sha256": hashlib.sha256(yubihsm_auth_spki).hexdigest(),
        "tpm2_nv_auth_value": tpm2_nv_auth_value,
        "tpm2_nv_auth_value_sha256": hashlib.sha256(tpm2_nv_auth_value).hexdigest(),
    }


def _mapped(root: Path, absolute: str) -> Path:
    return root.joinpath(*PurePosixPath(absolute).parts[1:])


def _make_writable(path: Path) -> None:
    os.chmod(path, 0o600)


def _stage(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    service_artifact: bytes | None = None,
    audit_tls_server_spki_sha256: str | None = None,
    authority_tls_server_spki_sha256: str | None = None,
):
    material = _material()
    override = {
        "ca_bundle": material["ca"],
        "server_certificate": material["server_certificate"],
        "audit_ca_bundle": material["ca"],
        "audit_client_certificate": material["audit_client_certificate"],
    }
    if service_artifact is not None:
        override["service_artifact"] = service_artifact
    item, _controller, profile, _envelope, _payloads, built = _package_case(
        tmp_path / "package",
        monkeypatch,
        supplied_override=override,
        audit_tls_server_spki_sha256=(
            material["audit_server_spki_sha256"]
            if audit_tls_server_spki_sha256 is None
            else audit_tls_server_spki_sha256
        ),
        authority_tls_server_spki_sha256=(
            hashlib.sha256(
                x509.load_pem_x509_certificate(material["server_certificate"])
                .public_key()
                .public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ).hexdigest()
            if authority_tls_server_spki_sha256 is None
            else authority_tls_server_spki_sha256
        ),
        yubihsm_auth_private_key_spki_sha256=material["yubihsm_auth_spki_sha256"],
        tpm2_nv_auth_value_sha256=material["tpm2_nv_auth_value_sha256"],
    )
    root = (tmp_path / "root").resolve()
    root.mkdir()
    archive = _mapped(
        root,
        credentials.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH,
    )
    archive.parent.mkdir(parents=True)
    archive.write_bytes(built.package_bytes)
    os.chmod(archive, 0o444)
    payloads = dict(built.payloads)
    for artifact in profile.artifacts:
        path = _mapped(root, artifact.install_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payloads[artifact.purpose])
        os.chmod(path, artifact.mode)
    credential_directory = _mapped(
        root,
        credentials.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_DIRECTORY,
    )
    credential_directory.mkdir(parents=True)
    names = credentials.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES
    values = {
        names["deployment_trust_pin"]: profile.deployment_authority_public_key,
        names["server_private_key"]: material["server_key"],
        names["audit_client_private_key"]: material["audit_client_key"],
        names["yubihsm_auth_private_key"]: material["yubihsm_auth_key"],
        names["tpm2_nv_auth_value"]: material["tpm2_nv_auth_value"],
    }
    for name, value in values.items():
        path = credential_directory / name
        path.write_bytes(value)
        os.chmod(path, 0o400)
    return item, profile, built, material, root, credential_directory


def test_exact_package_installed_artifacts_and_delivered_keys_verify(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, profile, built, material, root, credential_directory = _stage(tmp_path, monkeypatch)
    loaded = credentials.load_nano3_fixture_k230_monotonic_authority_credentials(
        filesystem_root=root
    )

    assert loaded.loaded_package.package == built
    assert loaded.package_archive_sha256 == hashlib.sha256(built.package_bytes).hexdigest()
    assert loaded.credential_directory == credential_directory
    assert loaded.server_private_key_path.read_bytes() == material["server_key"]
    assert loaded.audit_client_private_key_path.read_bytes() == material["audit_client_key"]
    assert loaded.yubihsm_auth_private_key_path.read_bytes() == material["yubihsm_auth_key"]
    assert loaded.tpm2_nv_auth_value_path.read_bytes() == material["tpm2_nv_auth_value"]
    assert loaded.external_trust_pin_verified is True
    assert loaded.installed_artifacts_verified is True
    assert loaded.server_key_match_verified is True
    assert loaded.audit_client_key_match_verified is True
    assert loaded.yubihsm_auth_key_match_verified is True
    assert loaded.tpm2_nv_auth_value_match_verified is True
    assert dict(loaded.installed_artifact_paths)["immutable_config"].is_file()
    assert set(dict(loaded.installed_artifact_paths)) == {
        artifact.purpose for artifact in profile.artifacts
    }
    assert loaded.credentials_provisioned_on_target is False
    assert loaded.production_key_custody_proven is False
    assert loaded.authorizes_mutation is False
    assert b"PRIVATE KEY" not in built.package_bytes
    assert profile.audit_tls_server_spki_sha256 == material["audit_server_spki_sha256"]
    assert item.base.bootrom_device.ctrl_count == 0


def test_wrong_external_pin_refuses_before_installed_artifact_acceptance(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _profile, _built, _material_value, root, directory = _stage(tmp_path, monkeypatch)
    pin = (
        directory
        / credentials.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES[
            "deployment_trust_pin"
        ]
    )
    _make_writable(pin)
    pin.write_bytes(b"z" * 32)
    with pytest.raises(
        credentials.Nano3FixtureK230MonotonicAuthorityCredentialError,
        match="package failed closed",
    ):
        credentials.load_nano3_fixture_k230_monotonic_authority_credentials(filesystem_root=root)


def test_swapped_private_keys_refuse_certificate_match(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _profile, _built, material, root, directory = _stage(tmp_path, monkeypatch)
    name = credentials.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES["server_private_key"]
    path = directory / name
    _make_writable(path)
    path.write_bytes(material["audit_client_key"])
    with pytest.raises(
        credentials.Nano3FixtureK230MonotonicAuthorityCredentialError,
        match="differs from its signed certificate",
    ):
        credentials.load_nano3_fixture_k230_monotonic_authority_credentials(filesystem_root=root)


@pytest.mark.parametrize(
    ("credential_name", "replacement", "match"),
    [
        (
            "yubihsm_auth_private_key",
            ec.generate_private_key(ec.SECP256R1()).private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
            "YubiHSM asymmetric-auth private key differs",
        ),
        ("tpm2_nv_auth_value", b"x" * 32, "TPM2 NV auth-value differs"),
    ],
)
def test_hardware_auth_credentials_must_match_signed_backend(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    credential_name: str,
    replacement: bytes,
    match: str,
) -> None:
    _item, _profile, _built, _material_value, root, directory = _stage(
        tmp_path, monkeypatch
    )
    name = credentials.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES[
        credential_name
    ]
    path = directory / name
    _make_writable(path)
    path.write_bytes(replacement)
    with pytest.raises(
        credentials.Nano3FixtureK230MonotonicAuthorityCredentialError,
        match=match,
    ):
        credentials.load_nano3_fixture_k230_monotonic_authority_credentials(
            filesystem_root=root
        )


def test_server_certificate_spki_must_match_signed_controller_deployment(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _profile, _built, _material_value, root, _directory = _stage(
        tmp_path,
        monkeypatch,
        authority_tls_server_spki_sha256="d" * 64,
    )
    with pytest.raises(
        credentials.Nano3FixtureK230MonotonicAuthorityCredentialError,
        match="signed server SPKI",
    ):
        credentials.load_nano3_fixture_k230_monotonic_authority_credentials(filesystem_root=root)


def test_installed_public_artifact_tamper_refuses(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, profile, _built, _material_value, root, _directory = _stage(tmp_path, monkeypatch)
    certificate = next(item for item in profile.artifacts if item.purpose == "server_certificate")
    path = _mapped(root, certificate.install_path)
    raw = path.read_bytes()
    _make_writable(path)
    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    os.chmod(path, certificate.mode)
    with pytest.raises(
        credentials.Nano3FixtureK230MonotonicAuthorityCredentialError,
        match="hash differs",
    ):
        credentials.load_nano3_fixture_k230_monotonic_authority_credentials(filesystem_root=root)


@pytest.mark.parametrize("change", ["missing", "extra"])
def test_credential_set_is_exact(tmp_path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    _item, _profile, _built, _material_value, root, directory = _stage(tmp_path, monkeypatch)
    if change == "missing":
        path = directory / "audit-client-private-key"
        _make_writable(path)
        path.unlink()
    else:
        (directory / "unexpected-secret").write_bytes(b"unexpected")
    with pytest.raises(
        credentials.Nano3FixtureK230MonotonicAuthorityCredentialError,
        match="unknown or missing",
    ):
        credentials.load_nano3_fixture_k230_monotonic_authority_credentials(filesystem_root=root)


def test_archive_containing_private_key_marker_refuses(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _profile, _built, _material_value, root, _directory = _stage(
        tmp_path,
        monkeypatch,
        service_artifact=b"#!/bin/sh\n# -----BEGIN PRIVATE KEY-----\nexit 77\n",
    )
    with pytest.raises(
        credentials.Nano3FixtureK230MonotonicAuthorityCredentialError,
        match="contains private-key material",
    ):
        credentials.load_nano3_fixture_k230_monotonic_authority_credentials(filesystem_root=root)


def test_symlinked_credential_refuses(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    _item, _profile, _built, _material_value, root, directory = _stage(tmp_path, monkeypatch)
    name = credentials.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES["server_private_key"]
    original = directory / name
    target = directory / "target-key"
    _make_writable(original)
    original.replace(target)
    try:
        original.symlink_to(target)
    except OSError:
        pytest.skip("file symlinks are unavailable")
    with pytest.raises(
        credentials.Nano3FixtureK230MonotonicAuthorityCredentialError,
        match="unknown or missing|must not be a symlink",
    ):
        credentials.load_nano3_fixture_k230_monotonic_authority_credentials(filesystem_root=root)


def test_module_is_transport_free_and_never_returns_private_key_bytes() -> None:
    source = Path(credentials.__file__).read_text(encoding="utf-8")
    assert "dcent_toolbox.transport" not in source
    assert "subprocess" not in source
    assert "socket" not in source
    assert "authorizes_mutation: bool = field(default=False, init=False)" in source
    assert "server_private_key: bytes" not in source
    assert "audit_client_private_key: bytes" not in source
