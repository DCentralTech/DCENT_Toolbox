# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import io
import json
import runpy
import tarfile
from dataclasses import fields, replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_package as package
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_main as authority_main
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_hardware_main as hardware_main,
)
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_adapter_protocol as adapter
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_backend_profile as hardware_backend,
)
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_journal as audit_journal
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_audit_protocol as audit_protocol,
)
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_runtime as audit_runtime
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_bootstrap as bootstrap
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_image_profile as image_profile,
)
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_image_release as image_release,
)
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_service as service
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_journal import (
    Nano3FixtureK230MonotonicAuthorityJournal,
    provision_nano3_fixture_k230_monotonic_authority_journal,
)


_DEPLOYMENT_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_deployment_profile.py"))
)
_deployment_case = _DEPLOYMENT_TEST["_case"]
_build_controller = _DEPLOYMENT_TEST["_build"]


def _payloads() -> dict[str, bytes]:
    return {
        "service_artifact": (
            authority_main.build_nano3_fixture_k230_monotonic_authority_service_launcher()
        ),
        "service_unit": b"[Service]\nUser=dcentauth\nNoNewPrivileges=yes\n",
        "immutable_config": b'{"schema":"dcent.nano3.authority-config.v1"}\n',
        "ca_bundle": b"-----BEGIN CERTIFICATE-----\nsynthetic-ca\n-----END CERTIFICATE-----\n",
        "server_certificate": (
            b"-----BEGIN CERTIFICATE-----\nsynthetic-server\n-----END CERTIFICATE-----\n"
        ),
        "audit_ca_bundle": (
            b"-----BEGIN CERTIFICATE-----\nsynthetic-audit-ca\n-----END CERTIFICATE-----\n"
        ),
        "audit_client_certificate": (
            b"-----BEGIN CERTIFICATE-----\nsynthetic-audit-client\n-----END CERTIFICATE-----\n"
        ),
        "hardware_adapter_artifact": (
            hardware_main.build_nano3_fixture_k230_monotonic_authority_hardware_launcher()
        ),
        "hardware_adapter_config": b'{"provider":"site-qualified-hardware"}\n',
        "audit_policy": b'{"sink":"external-append-only"}\n',
    }


def _raw_public(private: Ed25519PrivateKey) -> bytes:
    return private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def _hardware_profile(
    controller,
    *,
    yubihsm_auth_private_key_spki_sha256: str,
    tpm2_nv_auth_value_sha256: str,
) -> hardware_backend.Nano3FixtureK230MonotonicAuthorityBackendProfile:
    nv_name = "000b" + "a" * 64
    counter, signer, time_source = (
        hardware_backend.nano3_fixture_k230_monotonic_authority_backend_resource_ids(
            yubihsm_serial=12345678,
            yubihsm_signing_key_id=0x1234,
            yubihsm_signing_key_sequence=7,
            tpm2_nv_index=0x01800100,
            tpm2_nv_name_hex=nv_name,
            ptp_domain_number=0,
            ptp_grandmaster_identity="001122.fffe.334455",
        )
    )
    authority = controller.profile.monotonic_authority
    return hardware_backend.Nano3FixtureK230MonotonicAuthorityBackendProfile(
        schema=(hardware_backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROFILE_SCHEMA),
        provider=hardware_backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROVIDER,
        authority_id=authority.authority_id,
        journal_generation_id=controller.profile.journal_generation_id,
        counter_resource_id=counter,
        signer_resource_id=signer,
        trusted_time_source_id=time_source,
        authority_public_key=authority.authority_public_key,
        yubihsm_connector_url=(
            hardware_backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_URL
        ),
        yubihsm_python_package_version=(
            hardware_backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_PYTHON_VERSION
        ),
        yubihsm_serial=12345678,
        yubihsm_firmware_version=(2, 4, 1),
        yubihsm_device_public_key_spki_sha256="1" * 64,
        yubihsm_authentication_key_id=0x0100,
        yubihsm_auth_private_key_spki_sha256=yubihsm_auth_private_key_spki_sha256,
        yubihsm_signing_key_id=0x1234,
        yubihsm_signing_key_label="DCENT Nano3 Authority",
        yubihsm_signing_key_domains=1,
        yubihsm_signing_key_sequence=7,
        tpm2_device_path=(hardware_backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_DEVICE_PATH),
        tpm2_tcti="device:/dev/tpmrm0",
        tpm2_manufacturer=0x49465800,
        tpm2_firmware_version=0x0007000200190000,
        tpm2_properties_fixed_sha256="3" * 64,
        tpm2_nv_index=0x01800100,
        tpm2_nv_name_hex=nv_name,
        tpm2_nv_public_sha256="4" * 64,
        tpm2_nv_auth_value_sha256=tpm2_nv_auth_value_sha256,
        tpm2_getcap_path="/usr/bin/tpm2_getcap",
        tpm2_getcap_sha256="6" * 64,
        tpm2_nvreadpublic_path="/usr/bin/tpm2_nvreadpublic",
        tpm2_nvreadpublic_sha256="7" * 64,
        tpm2_nvread_path="/usr/bin/tpm2_nvread",
        tpm2_nvread_sha256="8" * 64,
        tpm2_nvincrement_path="/usr/bin/tpm2_nvincrement",
        tpm2_nvincrement_sha256="9" * 64,
        ptp_device_path=(hardware_backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_DEVICE_PATH),
        ptp_sysfs_identity_sha256="a" * 64,
        ptp_clock_name="dcent-gnss-phc",
        ptp_domain_number=0,
        ptp_grandmaster_identity="001122.fffe.334455",
        ptp_uds_path=hardware_backend.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP_UDS_PATH,
        ptp_time_source=0x20,
        ptp_max_abs_master_offset_ns=5_000_000,
        ptp_max_query_round_trip_ns=20_000_000,
        ptp_max_uncertainty_ns=26_000_000,
        pmc_path="/usr/sbin/pmc",
        pmc_sha256="b" * 64,
    )


def _hardware_from_payloads(payloads: dict[str, bytes], controller):
    authority = controller.profile.monotonic_authority
    return hardware_backend.parse_nano3_fixture_k230_monotonic_authority_backend_profile(
        profile_bytes=payloads["hardware_adapter_config"],
        expected_authority_id=authority.authority_id,
        expected_journal_generation_id=controller.profile.journal_generation_id,
        expected_authority_public_key=authority.authority_public_key,
    )


def _image_profile(controller):
    authority = controller.profile.monotonic_authority
    ak_der = (
        ec.derive_private_key(7, ec.SECP256R1())
        .public_key()
        .public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return image_profile.Nano3FixtureK230MonotonicAuthorityImageProfile(
        schema=image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_PROFILE_SCHEMA,
        image_profile_id="00000000-0000-4000-8000-000000000802",
        image_profile_revision=1,
        authority_id=authority.authority_id,
        journal_generation_id=controller.profile.journal_generation_id,
        authority_firmware_sha256="6" * 64,
        authority_image_sha256="7" * 64,
        authority_boot_chain_sha256="8" * 64,
        journal_storage_identity_sha256="9" * 64,
        physical_qualification_sha256="a" * 64,
        image_model=image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_MODEL,
        architecture=(image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_ARCHITECTURE),
        uki_path=image_profile.nano3_fixture_k230_monotonic_authority_uki_path("f" * 64),
        uki_sha256="8" * 64,
        systemd_stub_sha256="a" * 64,
        kernel_sha256="b" * 64,
        initrd_sha256="c" * 64,
        embedded_cmdline_sha256="d" * 64,
        rootfs_image_sha256="e" * 64,
        rootfs_verity_root_hash="f" * 64,
        rootfs_uuid="00000000-0000-4000-8000-000000000803",
        verity_hash_uuid="00000000-0000-4000-8000-000000000804",
        secure_boot_pk_sha256="1" * 64,
        secure_boot_kek_sha256="2" * 64,
        secure_boot_db_sha256="3" * 64,
        tpm2_ak_handle=image_profile.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AK_HANDLE,
        tpm2_ak_name_hex="000b" + "4" * 64,
        tpm2_ak_public_key_spki_der=ak_der,
        tpm2_ak_key_id="p256-spki-sha256:" + hashlib.sha256(ak_der).hexdigest(),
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
        tpm2_quote_sha256="5" * 64,
        tpm2_checkquote_path="/usr/bin/tpm2_checkquote",
        tpm2_checkquote_sha256="6" * 64,
    )


def _physical_qualification(
    measured_image_profile: image_profile.Nano3FixtureK230MonotonicAuthorityImageProfile,
) -> bytes:
    qualification = (
        image_release.Nano3FixtureK230MonotonicAuthorityImageQualification(
            schema=(
                image_release.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_SCHEMA
            ),
            qualification_id="00000000-0000-4000-8000-000000000805",
            qualified_at_utc=1_787_465_500,
            image_profile_id=measured_image_profile.image_profile_id,
            image_profile_revision=measured_image_profile.image_profile_revision,
            authority_id=measured_image_profile.authority_id,
            journal_generation_id=measured_image_profile.journal_generation_id,
            authority_firmware_sha256=(
                measured_image_profile.authority_firmware_sha256
            ),
            authority_firmware_evidence_sha256="7" * 64,
            journal_storage_identity_sha256=(
                measured_image_profile.journal_storage_identity_sha256
            ),
            journal_storage_evidence_sha256="8" * 64,
            secure_boot_pk_sha256=measured_image_profile.secure_boot_pk_sha256,
            secure_boot_kek_sha256=measured_image_profile.secure_boot_kek_sha256,
            secure_boot_db_sha256=measured_image_profile.secure_boot_db_sha256,
            secure_boot_enrollment_evidence_sha256="9" * 64,
            authorized_uki_signing_certificate_sha256="a" * 64,
            authorized_pcr_signing_certificate_sha256="b" * 64,
            tpm2_ak_name_hex=measured_image_profile.tpm2_ak_name_hex,
            tpm2_ak_public_key_spki_der=(
                measured_image_profile.tpm2_ak_public_key_spki_der
            ),
            tpm2_ak_key_id=measured_image_profile.tpm2_ak_key_id,
            tpm2_ak_evidence_sha256="c" * 64,
            baseline_pcrs=measured_image_profile.baseline_pcrs,
            baseline_event_log_evidence_sha256="d" * 64,
        )
    )
    return image_release.canonical_nano3_fixture_k230_monotonic_authority_image_qualification_bytes(
        qualification
    )


def _case(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    supplied_override: dict[str, bytes] | None = None,
    image_profile_transform=None,
    audit_tls_server_spki_sha256: str = "c" * 64,
    authority_tls_server_spki_sha256: str = "b" * 64,
    yubihsm_auth_private_key_spki_sha256: str = "2" * 64,
    tpm2_nv_auth_value_sha256: str = "5" * 64,
):
    item = _deployment_case(tmp_path, monkeypatch)
    item.profile = replace(
        item.profile,
        monotonic_authority=replace(
            item.profile.monotonic_authority,
            tls_server_spki_sha256=authority_tls_server_spki_sha256,
        ),
    )
    controller = _build_controller(item)
    backend_profile = _hardware_profile(
        controller,
        yubihsm_auth_private_key_spki_sha256=yubihsm_auth_private_key_spki_sha256,
        tpm2_nv_auth_value_sha256=tpm2_nv_auth_value_sha256,
    )
    measured_image_profile = _image_profile(controller)
    if image_profile_transform is not None:
        measured_image_profile = image_profile_transform(measured_image_profile)
    physical_qualification = _physical_qualification(measured_image_profile)
    measured_image_profile = replace(
        measured_image_profile,
        physical_qualification_sha256=hashlib.sha256(
            physical_qualification
        ).hexdigest(),
    )
    supplied = _payloads()
    if supplied_override is not None:
        supplied.update(supplied_override)
    audit_public = _raw_public(Ed25519PrivateKey.from_private_bytes(b"u" * 32))
    audit_key_id = "ed25519-sha256:" + hashlib.sha256(audit_public).hexdigest()
    bootstrap_value = bootstrap.build_nano3_fixture_k230_monotonic_authority_bootstrap(
        package_deployment_id="00000000-0000-4000-8000-000000000801",
        package_deployment_revision=1,
        controller_deployment=controller,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.deployment_private.sign,
    )
    bootstrap_envelope = (
        bootstrap.canonical_nano3_fixture_k230_monotonic_authority_bootstrap_envelope_bytes(
            bootstrap_value
        )
    )
    payloads = package.build_nano3_fixture_k230_monotonic_authority_package_payloads(
        service_artifact=supplied["service_artifact"],
        bootstrap_envelope_bytes=bootstrap_envelope,
        ca_bundle=supplied["ca_bundle"],
        server_certificate=supplied["server_certificate"],
        audit_ca_bundle=supplied["audit_ca_bundle"],
        audit_client_certificate=supplied["audit_client_certificate"],
        hardware_adapter_artifact=supplied["hardware_adapter_artifact"],
        hardware_backend_profile=backend_profile,
        authority_image_profile=measured_image_profile,
        physical_qualification_bytes=physical_qualification,
        controller_deployment=controller,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        package_deployment_id="00000000-0000-4000-8000-000000000801",
        package_deployment_revision=1,
        service_account="dcentauth",
        listen_ip="10.40.0.2",
        controller_network_cidr="10.40.0.0/24",
        network_interface_mac="02:00:00:00:40:02",
        audit_route_gateway_ip="10.40.0.1",
        audit_sink_id="append-only:audit-collector-1",
        audit_sink_key_id=audit_key_id,
        audit_sink_public_key=audit_public,
        audit_endpoint_url="https://10.41.0.2:9445/v1/dcent/nano3/authority-audit",
        audit_network_cidr="10.41.0.0/24",
        audit_tls_server_spki_sha256=audit_tls_server_spki_sha256,
    )
    artifacts = package.build_nano3_fixture_k230_monotonic_authority_artifacts(payloads)
    profile = package.Nano3FixtureK230MonotonicAuthorityPackageProfile(
        schema=package.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_SCHEMA,
        deployment_id="00000000-0000-4000-8000-000000000801",
        deployment_revision=1,
        controller_deployment_profile_sha256=hashlib.sha256(controller.record_bytes).hexdigest(),
        authority_id=item.profile.monotonic_authority.authority_id,
        journal_generation_id=item.profile.journal_generation_id,
        authority_firmware_sha256="6" * 64,
        authority_image_sha256="7" * 64,
        authority_boot_chain_sha256="8" * 64,
        journal_storage_identity_sha256="9" * 64,
        service_account="dcentauth",
        listen_ip="10.40.0.2",
        controller_network_cidr="10.40.0.0/24",
        network_interface_mac="02:00:00:00:40:02",
        audit_route_gateway_ip="10.40.0.1",
        counter_resource_id=backend_profile.counter_resource_id,
        signer_resource_id=backend_profile.signer_resource_id,
        trusted_time_source_id=backend_profile.trusted_time_source_id,
        audit_sink_id="append-only:audit-collector-1",
        audit_sink_key_id=audit_key_id,
        audit_sink_public_key=audit_public,
        audit_endpoint_url="https://10.41.0.2:9445/v1/dcent/nano3/authority-audit",
        audit_network_cidr="10.41.0.0/24",
        audit_tls_server_spki_sha256=audit_tls_server_spki_sha256,
        artifacts=artifacts,
        deployment_authority_key_id=item.profile.deployment_authority_key_id,
        deployment_authority_public_key=item.profile.deployment_authority_public_key,
        issued_at_utc=1_787_465_600,
    )
    envelope = package.build_nano3_fixture_k230_monotonic_authority_package_envelope(
        profile=profile,
        controller_deployment=controller,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.deployment_private.sign,
    )
    built = package.build_nano3_fixture_k230_monotonic_authority_package(
        envelope=envelope,
        payloads=payloads,
        controller_deployment=controller,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
    )
    return item, controller, profile, envelope, payloads, built


def _verify(item, controller, profile, raw: bytes):
    return package.verify_nano3_fixture_k230_monotonic_authority_package(
        package_bytes=raw,
        expected_profile=profile,
        controller_deployment=controller,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
    )


def _custom_archive(built, *, mutate_name: str | None = None, mutation: str = "") -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        members = (
            ("manifest.json", built.envelope.record_bytes, 0o444),
            ("manifest.sig", built.envelope.signature, 0o444),
            *(
                (
                    "payload/" + artifact.purpose,
                    dict(built.payloads)[artifact.purpose],
                    artifact.mode,
                )
                for artifact in built.envelope.profile.artifacts
            ),
        )
        for name, value, mode in members:
            info = tarfile.TarInfo(name)
            info.size = len(value)
            info.mode = mode
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mtime = 0
            if name == mutate_name and mutation == "mode":
                info.mode ^= 0o020
            if name == mutate_name and mutation == "owner":
                info.uid = 1000
            if name == mutate_name and mutation == "mtime":
                info.mtime = 1
            if name == mutate_name and mutation == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/shadow"
                info.size = 0
                archive.addfile(info)
            else:
                archive.addfile(info, io.BytesIO(value))
        if mutation == "extra":
            info = tarfile.TarInfo("payload/extra")
            info.size = 1
            info.mode = 0o444
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mtime = 0
            archive.addfile(info, io.BytesIO(b"x"))
    return output.getvalue()


def test_signed_authority_package_is_deterministic_exact_and_non_authorizing(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, controller, profile, envelope, payloads, built = _case(tmp_path, monkeypatch)
    verified = _verify(item, controller, profile, built.package_bytes)
    loaded = package.load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
    )
    repeated = package.build_nano3_fixture_k230_monotonic_authority_package(
        envelope=envelope,
        payloads=payloads,
        controller_deployment=controller,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
    )
    manifest = json.loads(envelope.record_bytes)

    assert verified == built
    assert loaded.package == built
    assert loaded.bootstrap.controller_deployment == controller
    assert loaded.external_trust_pin_verified is True
    assert loaded.installed_proven is False
    assert loaded.authorizes_device_contact is False
    assert loaded.authorizes_mutation is False
    assert repeated.package_bytes == built.package_bytes
    assert tuple(name for name, _value in built.payloads) == tuple(payloads)
    assert dict(built.payloads)["service_artifact"] == (
        authority_main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_LAUNCHER
    )
    assert (
        manifest["controller_deployment_profile_sha256"]
        == hashlib.sha256(controller.record_bytes).hexdigest()
    )
    assert manifest["hardware"] == {
        "audit_sink_id": "append-only:audit-collector-1",
        "audit_sink_key_id": profile.audit_sink_key_id,
        "audit_sink_public_key_hex": profile.audit_sink_public_key.hex(),
        "audit_endpoint_url": profile.audit_endpoint_url,
        "audit_network_cidr": profile.audit_network_cidr,
        "audit_tls_server_spki_sha256": profile.audit_tls_server_spki_sha256,
        "counter_resource_id": profile.counter_resource_id,
        "signer_resource_id": profile.signer_resource_id,
        "trusted_time_source_id": profile.trusted_time_source_id,
    }
    assert manifest["authority"]["listen_ip"] == "10.40.0.2"
    assert manifest["authority"]["controller_network_cidr"] == "10.40.0.0/24"
    assert manifest["authority"]["network_interface_mac"] == "02:00:00:00:40:02"
    assert manifest["authority"]["audit_route_gateway_ip"] == "10.40.0.1"
    reconstructed = bootstrap.parse_nano3_fixture_k230_monotonic_authority_bootstrap_envelope(
        envelope_bytes=dict(built.payloads)["bootstrap_profile"],
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        expected_package_deployment_id=profile.deployment_id,
        expected_package_deployment_revision=profile.deployment_revision,
    )
    assert reconstructed.controller_deployment == controller
    assert tuple(item["purpose"] for item in manifest["artifacts"])[3] == "bootstrap_profile"
    runtime_config = json.loads(dict(built.payloads)["immutable_config"])
    assert runtime_config["paths"]["bootstrap_profile"] == (
        "/etc/dcent/nano3-k230-monotonic-authority-bootstrap.json"
    )
    assert runtime_config["paths"]["image_profile"] == (
        "/etc/dcent/nano3-k230-monotonic-authority-image.json"
    )
    assert runtime_config["paths"]["physical_qualification"] == (
        "/usr/share/dcent/nano3-authority-image-qualification.json"
    )
    measured_image = image_profile.parse_nano3_fixture_k230_monotonic_authority_image_profile(
        profile_bytes=dict(built.payloads)["image_profile"],
        expected_authority_id=profile.authority_id,
        expected_journal_generation_id=profile.journal_generation_id,
    )
    assert measured_image.authority_image_sha256 == profile.authority_image_sha256
    assert measured_image.authority_boot_chain_sha256 == profile.authority_boot_chain_sha256
    retained_qualification = (
        image_release.parse_nano3_fixture_k230_monotonic_authority_image_qualification(
            dict(built.payloads)["physical_qualification"]
        )
    )
    assert retained_qualification.authority_id == profile.authority_id
    assert hashlib.sha256(dict(built.payloads)["physical_qualification"]).hexdigest() == (
        measured_image.physical_qualification_sha256
    )
    selected_backend = _hardware_from_payloads(dict(built.payloads), controller)
    assert selected_backend.counter_resource_id == profile.counter_resource_id
    assert selected_backend.signer_resource_id == profile.signer_resource_id
    assert selected_backend.trusted_time_source_id == profile.trusted_time_source_id
    unit = dict(built.payloads)["service_unit"]
    assert b"PrivateDevices=no\n" in unit
    assert b"DevicePolicy=closed\n" in unit
    assert b"DeviceAllow=/dev/tpmrm0 rw\n" in unit
    assert b"DeviceAllow=/dev/ptp0 r\n" in unit
    assert b"CapabilityBoundingSet=\n" in unit
    assert b"IPAddressDeny=any\nIPAddressAllow=127.0.0.1/32\n" in unit
    assert b"IPAddressAllow=10.40.0.0/24\n" in unit
    assert b"IPAddressAllow=10.41.0.0/24\n" in unit
    assert b"Requires=systemd-networkd.service systemd-networkd-wait-online.service " in unit
    assert (
        b"ReadWritePaths=/var/lib/dcent/nano3-k230-monotonic-authority "
        b"/var/lib/dcent/nano3-k230-monotonic-authority-audit\n"
    ) in unit
    assert unit.count(b"LoadCredentialEncrypted=") == 5
    assert b"authority-server-private-key.cred\n" in unit
    assert b"authority-audit-client-private-key.cred\n" in unit
    assert b"authority-yubihsm-auth-private-key.cred\n" in unit
    assert b"authority-tpm2-nv-auth-value.cred\n" in unit
    credential_policy = json.loads(dict(built.payloads)["credential_policy"])
    assert set(credential_policy["credentials"]) == {
        "deployment_trust_pin",
        "server_private_key",
        "audit_client_private_key",
        "yubihsm_auth_private_key",
        "tpm2_nv_auth_value",
    }
    assert credential_policy["requirements"] == {
        "load_credential_encrypted": True,
        "private_keys_absent_from_environment": True,
        "private_keys_absent_from_package": True,
        "runtime_read_only": True,
        "startup_refuses_missing_or_mismatched_credentials": True,
        "tpm2_or_host_bound_encryption": True,
    }
    assert credential_policy["claims"]["credentials_provisioned"] is False
    assert dict(built.payloads)["network_config"] == (
        b"[Match]\n"
        b"MACAddress=02:00:00:00:40:02\n"
        b"Type=ether\n"
        b"\n"
        b"[Link]\n"
        b"RequiredForOnline=yes\n"
        b"RequiredFamilyForOnline=ipv4\n"
        b"ActivationPolicy=up\n"
        b"\n"
        b"[Network]\n"
        b"Address=10.40.0.2/24\n"
        b"DHCP=no\n"
        b"IPv6AcceptRA=no\n"
        b"IPv6SendRA=no\n"
        b"LinkLocalAddressing=no\n"
        b"LLDP=no\n"
        b"EmitLLDP=no\n"
        b"MulticastDNS=no\n"
        b"LLMNR=no\n"
        b"DNSDefaultRoute=no\n"
        b"IPForward=no\n"
        b"IPMasquerade=no\n"
        b"\n"
        b"[Route]\n"
        b"Destination=10.41.0.0/24\n"
        b"Gateway=10.40.0.1\n"
        b"GatewayOnLink=no\n"
    )
    assert runtime_config["audit_endpoint_url"] == profile.audit_endpoint_url
    assert runtime_config["credential_directory"].startswith("/run/credentials/")
    assert manifest["requirements"] == {
        "dedicated_service_account": True,
        "durable_external_audit": True,
        "hardware_counter": True,
        "immutable_config": True,
        "network_isolation": True,
        "non_exportable_signing_key": True,
        "process_exclusive": True,
        "qualified_update_recovery": True,
        "read_only_rootfs": True,
        "rollback_protected_storage": True,
        "supervised_fail_closed": True,
        "trusted_time": True,
        "verified_boot": True,
    }
    loaded = package.load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
    )
    for value in (profile, envelope, built, loaded):
        assert value.authority_image_proven is False
        assert value.protected_hardware_proven is False
        assert value.deployed_authority_proven is False
        assert value.authorizes_device_contact is False
        assert value.authorizes_mutation is False
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


def test_profile_proof_claims_are_constructor_inaccessible(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _controller, profile, envelope, _payloads_value, built = _case(tmp_path, monkeypatch)
    for value in (profile, envelope, built):
        guarded = {
            item.name: item
            for item in fields(value)
            if item.name.endswith("_proven") or item.name.startswith("authorizes_")
        }
        assert guarded
        assert all(not item.init for item in guarded.values())
        assert all(getattr(value, name) is False for name in guarded)


def test_trust_pin_loader_rejects_wrong_pin_and_manifest_bitflip(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _controller, profile, envelope, _payloads_value, built = _case(tmp_path, monkeypatch)
    wrong = b"x" * 32
    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="signature is invalid for the external trust pin",
    ):
        package.load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=wrong,
        )

    offset = built.package_bytes.index(envelope.record_bytes)
    changed = bytearray(built.package_bytes)
    changed[offset] ^= 1
    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="signature is invalid for the external trust pin",
    ):
        package.load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=bytes(changed),
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        )


def test_trust_pin_loaded_profiles_construct_real_service_without_binding(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _controller, profile, _envelope, _payloads_value, built = _case(tmp_path, monkeypatch)
    loaded = package.load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
    )
    authority_root = provision_nano3_fixture_k230_monotonic_authority_journal(
        root=(tmp_path / "loaded-authority-journal").resolve(),
        deployment_profile_sha256=hashlib.sha256(
            loaded.bootstrap.controller_deployment.record_bytes
        ).hexdigest(),
        journal_generation_id=(
            loaded.bootstrap.controller_deployment.profile.journal_generation_id
        ),
    )
    journal = Nano3FixtureK230MonotonicAuthorityJournal(
        authority_root,
        deployment=loaded.bootstrap.controller_deployment,
    )
    counter = {"value": 0}

    def advance(_generation: str, expected: int, _request_sha256: str) -> int:
        counter["value"] = expected + 1
        return counter["value"]

    adapter_profile = (
        adapter.load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        )
    )
    adapter_ids = iter(f"00000000-0000-4000-8000-{value:012d}" for value in range(901, 920))

    def exchange(request_bytes: bytes) -> bytes:
        return adapter.handle_nano3_fixture_k230_monotonic_authority_adapter_request(
            request_bytes=request_bytes,
            profile=adapter_profile,
            counter_reader=lambda _generation: counter["value"],
            counter_advancer=advance,
            signer=item.authority_private.sign,
            clock=lambda: profile.issued_at_utc,
        )

    adapter_client = adapter.Nano3FixtureK230MonotonicAuthorityAdapterClient(
        profile=adapter_profile,
        exchange=exchange,
        clock=lambda: profile.issued_at_utc,
        request_id=lambda: next(adapter_ids),
    )
    hardware = adapter.build_nano3_fixture_k230_monotonic_authority_remote_hardware(adapter_client)
    audit_profile = (
        audit_protocol.load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        )
    )
    audit_root = (tmp_path / "loaded-audit-journal").resolve()
    audit_journal.provision_nano3_fixture_k230_monotonic_authority_audit_journal(
        root=audit_root,
        profile=audit_profile,
    )
    audit_store = audit_journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(
        root=audit_root,
        profile=audit_profile,
    )
    audit_private = Ed25519PrivateKey.from_private_bytes(b"u" * 32)
    audit_state = {"sequence": 0, "head": "0" * 64}

    def audit_exchange(event_envelope: bytes) -> bytes:
        acknowledgement = (
            audit_protocol.acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
                event_envelope_bytes=event_envelope,
                profile=audit_profile,
                accepted_at_utc=profile.issued_at_utc,
                expected_sequence=audit_state["sequence"] + 1,
                expected_predecessor_ack_sha256=audit_state["head"],
                sink_signer=audit_private.sign,
            )
        )
        audit_state["sequence"] = acknowledgement.sequence
        audit_state["head"] = hashlib.sha256(acknowledgement.envelope_bytes).hexdigest()
        return acknowledgement.envelope_bytes

    audit_ids = iter(f"00000000-0000-4000-8000-{value:012d}" for value in range(950, 970))
    authority_audit = audit_runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntime(
        journal=audit_store,
        authority_signer=item.authority_private.sign,
        exchange=audit_exchange,
        clock=lambda: profile.issued_at_utc,
        event_id=lambda: next(audit_ids),
    )
    tls_root = tmp_path / "loaded-tls"
    tls_root.mkdir()
    ca = tls_root / "ca.pem"
    certificate = tls_root / "server.pem"
    private_key = tls_root / "server.key"
    for path in (ca, certificate, private_key):
        path.touch()
    # The service refuses a group/other-accessible key on POSIX; the default umask is not private.
    private_key.chmod(0o600)
    https_profile = service.Nano3FixtureK230MonotonicAuthorityHttpsProfile(
        deployment=loaded.bootstrap.controller_deployment,
        endpoint_profile=loaded.bootstrap.endpoint_profile,
        acquisition_profile=loaded.bootstrap.acquisition_profile,
        listen_ip=profile.listen_ip,
        ca_bundle_path=ca.resolve(),
        server_certificate_path=certificate.resolve(),
        server_private_key_path=private_key.resolve(),
    )
    authority_service = service.Nano3FixtureK230MonotonicAuthorityService(
        profile=https_profile,
        journal=journal,
        hardware=hardware,
        audit=authority_audit,
        clock=lambda: profile.issued_at_utc,
    )

    assert authority_service.listen_address == (profile.listen_ip, 9444)
    assert loaded.bootstrap.controller_deployment.profile == item.profile
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


@pytest.mark.parametrize(
    ("field_name", "replacement", "match"),
    [
        ("schema", "wrong", "schema mismatch"),
        ("deployment_id", "wrong", "must be a UUID"),
        ("deployment_revision", 0, "revision is invalid"),
        ("controller_deployment_profile_sha256", "a" * 64, "identities differ"),
        ("authority_id", "other-authority", "identities differ"),
        ("journal_generation_id", "00000000-0000-4000-8000-000000000999", "identities differ"),
        ("authority_image_sha256", "0" * 64, "nonzero SHA-256"),
        ("service_account", "Root Account", "service account is invalid"),
        ("listen_ip", "127.0.0.1", "private isolation"),
        ("controller_network_cidr", "10.0.0.0/8", "private isolation"),
        ("network_interface_mac", "02:00:00:00:40:ZZ", "canonical lowercase"),
        ("network_interface_mac", "01:00:00:00:40:02", "nonzero unicast"),
        ("audit_route_gateway_ip", "10.42.0.1", "private isolation"),
        ("audit_endpoint_url", "https://localhost:9445/wrong", "invalid"),
        ("audit_network_cidr", "10.0.0.0/8", "private isolation"),
        ("audit_tls_server_spki_sha256", "0" * 64, "nonzero SHA-256"),
        ("counter_resource_id", "bad resource", "bounded ASCII"),
        (
            "audit_sink_key_id",
            "ed25519-sha256:" + ("a" * 64),
            "audit sink key ID differs",
        ),
        ("audit_sink_public_key", b"v" * 32, "audit sink key ID differs"),
        ("issued_at_utc", 0, "issue time is invalid"),
    ],
)
def test_invalid_or_cross_authority_profile_refuses_before_signing(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    field_name: str,
    replacement: object,
    match: str,
) -> None:
    item, controller, profile, _envelope, _payloads_value, _built = _case(tmp_path, monkeypatch)
    calls = []
    changed = replace(profile, **{field_name: replacement})

    with pytest.raises(package.Nano3FixtureK230MonotonicAuthorityPackageError, match=match):
        package.build_nano3_fixture_k230_monotonic_authority_package_envelope(
            profile=changed,
            controller_deployment=controller,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            signer=lambda value: calls.append(value),
        )

    assert calls == []
    assert item.base.bootrom_device.ctrl_count == 0


@pytest.mark.parametrize(
    ("change", "match"),
    [
        ({"purpose": "other"}, "layout differs"),
        ({"install_path": "/tmp/service"}, "layout differs"),
        ({"mode": 0o777}, "layout differs"),
        ({"sha256": "0" * 64}, "nonzero SHA-256"),
        ({"size_bytes": 0}, "size is invalid"),
    ],
)
def test_artifact_layout_hash_mode_and_size_are_exact(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    change: dict[str, object],
    match: str,
) -> None:
    item, controller, profile, _envelope, _payloads_value, _built = _case(tmp_path, monkeypatch)
    changed_artifact = replace(profile.artifacts[0], **change)
    changed = replace(profile, artifacts=(changed_artifact, *profile.artifacts[1:]))

    with pytest.raises(package.Nano3FixtureK230MonotonicAuthorityPackageError, match=match):
        package.canonical_nano3_fixture_k230_monotonic_authority_package_profile_bytes(
            changed,
            controller_deployment=controller,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
        )


def test_wrong_signer_record_signature_and_payload_refuse(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, controller, profile, envelope, payloads, _built = _case(tmp_path, monkeypatch)
    wrong = Ed25519PrivateKey.generate()
    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="self-verification",
    ):
        package.build_nano3_fixture_k230_monotonic_authority_package_envelope(
            profile=profile,
            controller_deployment=controller,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            signer=wrong.sign,
        )

    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="deployment signature",
    ):
        package.verify_nano3_fixture_k230_monotonic_authority_package_envelope(
            record_bytes=envelope.record_bytes,
            signature=wrong.sign(envelope.record_bytes),
            expected_profile=profile,
            controller_deployment=controller,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
        )

    changed = dict(payloads)
    changed["service_artifact"] += b"tamper"
    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="differs from its manifest",
    ):
        package.build_nano3_fixture_k230_monotonic_authority_package(
            envelope=envelope,
            payloads=changed,
            controller_deployment=controller,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
        )


def test_even_signed_weakened_unit_or_config_refuses(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, controller, profile, _envelope, payloads, _built = _case(tmp_path, monkeypatch)
    cases = (
        (
            "service_unit",
            payloads["service_unit"].replace(
                b"DeviceAllow=/dev/tpmrm0 rw", b"DeviceAllow=/dev/tpmrm0 r "
            ),
        ),
        (
            "immutable_config",
            payloads["immutable_config"].replace(
                b'"authorizes_mutation":false', b'"authorizes_mutation":true '
            ),
        ),
        (
            "hardware_adapter_config",
            payloads["hardware_adapter_config"].replace(
                b'"system_wall_clock_forbidden":true',
                b'"system_wall_clock_forbidden":false',
            ),
        ),
        (
            "image_profile",
            payloads["image_profile"].replace(b'"secure_boot":true', b'"secure_boot":false'),
        ),
        (
            "physical_qualification",
            payloads["physical_qualification"].replace(
                b'"firmware_sha256":"6666', b'"firmware_sha256":"e666'
            ),
        ),
        (
            "audit_policy",
            payloads["audit_policy"].replace(b'"fail_closed":true', b'"fail_closed":false'),
        ),
        (
            "network_config",
            payloads["network_config"].replace(b"DHCP=no", b"DHCP=yes"),
        ),
    )
    for purpose, value in cases:
        changed_payloads = dict(payloads)
        changed_payloads[purpose] = value
        changed_profile = replace(
            profile,
            artifacts=package.build_nano3_fixture_k230_monotonic_authority_artifacts(
                changed_payloads
            ),
        )
        changed_envelope = package.build_nano3_fixture_k230_monotonic_authority_package_envelope(
            profile=changed_profile,
            controller_deployment=controller,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            signer=item.deployment_private.sign,
        )

        with pytest.raises(
            package.Nano3FixtureK230MonotonicAuthorityPackageError,
            match=(
                "hardened unit or immutable configuration differs|"
                    "authority hardware backend failed closed|"
                    "authority image profile failed closed|"
                    "authority physical qualification failed closed|"
                    "authority physical qualification .*differs"
            ),
        ):
            package.build_nano3_fixture_k230_monotonic_authority_package(
                envelope=changed_envelope,
                payloads=changed_payloads,
                controller_deployment=controller,
                endpoint_profile=item.base.agent.endpoint_profile,
                acquisition_profile=item.base.profile,
            )


def test_signed_manifest_cannot_substitute_image_profile_identities(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, controller, profile, _envelope, payloads, _built = _case(tmp_path, monkeypatch)
    changed_profile = replace(profile, authority_image_sha256="a" * 64)
    changed_envelope = package.build_nano3_fixture_k230_monotonic_authority_package_envelope(
        profile=changed_profile,
        controller_deployment=controller,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.deployment_private.sign,
    )

    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="image profile identities differ",
    ):
        package.build_nano3_fixture_k230_monotonic_authority_package(
            envelope=changed_envelope,
            payloads=payloads,
            controller_deployment=controller,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
        )


def test_bootstrap_for_other_package_revision_refuses_before_artifact_binding(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, controller, profile, _envelope, payloads, _built = _case(tmp_path, monkeypatch)
    other = bootstrap.build_nano3_fixture_k230_monotonic_authority_bootstrap(
        package_deployment_id=profile.deployment_id,
        package_deployment_revision=profile.deployment_revision + 1,
        controller_deployment=controller,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.deployment_private.sign,
    )
    other_bytes = (
        bootstrap.canonical_nano3_fixture_k230_monotonic_authority_bootstrap_envelope_bytes(other)
    )

    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="bootstrap package revision differs",
    ):
        package.build_nano3_fixture_k230_monotonic_authority_package_payloads(
            service_artifact=payloads["service_artifact"],
            bootstrap_envelope_bytes=other_bytes,
            ca_bundle=payloads["ca_bundle"],
            server_certificate=payloads["server_certificate"],
            audit_ca_bundle=payloads["audit_ca_bundle"],
            audit_client_certificate=payloads["audit_client_certificate"],
            hardware_adapter_artifact=payloads["hardware_adapter_artifact"],
            hardware_backend_profile=_hardware_from_payloads(payloads, controller),
            authority_image_profile=image_profile.parse_nano3_fixture_k230_monotonic_authority_image_profile(
                profile_bytes=payloads["image_profile"],
                expected_authority_id=profile.authority_id,
                expected_journal_generation_id=profile.journal_generation_id,
            ),
            physical_qualification_bytes=payloads["physical_qualification"],
            controller_deployment=controller,
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            package_deployment_id=profile.deployment_id,
            package_deployment_revision=profile.deployment_revision,
            service_account=profile.service_account,
            listen_ip=profile.listen_ip,
            controller_network_cidr=profile.controller_network_cidr,
            network_interface_mac=profile.network_interface_mac,
            audit_route_gateway_ip=profile.audit_route_gateway_ip,
            audit_sink_id=profile.audit_sink_id,
            audit_sink_key_id=profile.audit_sink_key_id,
            audit_sink_public_key=profile.audit_sink_public_key,
            audit_endpoint_url=profile.audit_endpoint_url,
            audit_network_cidr=profile.audit_network_cidr,
            audit_tls_server_spki_sha256=profile.audit_tls_server_spki_sha256,
        )


@pytest.mark.parametrize(
    ("name", "mutation", "match"),
    [
        ("payload/service_artifact", "mode", "metadata differs"),
        ("payload/service_artifact", "owner", "metadata differs"),
        ("payload/service_artifact", "mtime", "metadata differs"),
        ("payload/service_artifact", "symlink", "metadata differs"),
        (None, "extra", "member set or order differs"),
    ],
)
def test_archive_metadata_links_and_extra_members_refuse_without_extraction(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    name: str | None,
    mutation: str,
    match: str,
) -> None:
    item, controller, profile, _envelope, _payloads_value, built = _case(tmp_path, monkeypatch)
    raw = _custom_archive(built, mutate_name=name, mutation=mutation)

    with pytest.raises(package.Nano3FixtureK230MonotonicAuthorityPackageError, match=match):
        _verify(item, controller, profile, raw)


def test_payload_bitflip_and_noncanonical_trailing_blocks_refuse(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, controller, profile, _envelope, payloads, built = _case(tmp_path, monkeypatch)
    marker = payloads["service_artifact"]
    offset = built.package_bytes.index(marker)
    changed = bytearray(built.package_bytes)
    changed[offset] ^= 1

    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="differs from its manifest",
    ):
        _verify(item, controller, profile, bytes(changed))
    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="not byte-exact canonical",
    ):
        _verify(item, controller, profile, built.package_bytes + (b"\0" * 512))


def test_payload_builder_requires_exact_ordered_immutable_bytes(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _controller, _profile, _envelope, payloads, _built = _case(tmp_path, monkeypatch)
    reordered = {name: payloads[name] for name in reversed(tuple(payloads))}
    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="exact ordered purpose set",
    ):
        package.build_nano3_fixture_k230_monotonic_authority_artifacts(reordered)
    changed = dict(payloads)
    changed["service_artifact"] = bytearray(changed["service_artifact"])
    with pytest.raises(
        package.Nano3FixtureK230MonotonicAuthorityPackageError,
        match="invalid or oversized",
    ):
        package.build_nano3_fixture_k230_monotonic_authority_artifacts(changed)


def test_module_imports_only_core_and_has_no_usb_or_runtime_wiring() -> None:
    source = Path(package.__file__).read_text(encoding="utf-8")

    assert "dcent_toolbox.cli" not in source
    assert "dcent_toolbox.transport" not in source
    assert "k230_kburn" not in source
    assert "pyusb" not in source
    assert "serve_forever" not in source
    assert "extractall" not in source
    assert "authorizes_mutation: bool = field(default=False, init=False)" in source
