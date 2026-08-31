# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Signed deterministic deployment package for the independent Nano 3 authority.

The package binds the separately booted authority image, immutable service
payload, TLS public material, hardware-adapter boundary, storage identity,
trusted time, and audit sink to the already signed fixture-controller
deployment. Verification is read-only: this module never extracts a package,
binds a listener, opens USB, or authorizes device contact or mutation.
"""

from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import re
import tarfile
import uuid
from dataclasses import dataclass, field, fields
from typing import Callable, Mapping, Tuple
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_protocol import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENTS,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_bootstrap import (
    Nano3FixtureK230MonotonicAuthorityBootstrap,
    Nano3FixtureK230MonotonicAuthorityBootstrapError,
    parse_nano3_fixture_k230_monotonic_authority_bootstrap_envelope,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_backend_profile import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROFILE_SCHEMA,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AUTH_CREDENTIAL,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_AUTH_CREDENTIAL,
    Nano3FixtureK230MonotonicAuthorityBackendProfile,
    Nano3FixtureK230MonotonicAuthorityBackendProfileError,
    canonical_nano3_fixture_k230_monotonic_authority_backend_profile_bytes,
    parse_nano3_fixture_k230_monotonic_authority_backend_profile,
    validate_nano3_fixture_k230_monotonic_authority_backend_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_profile import (
    Nano3FixtureK230MonotonicAuthorityImageProfile,
    Nano3FixtureK230MonotonicAuthorityImageProfileError,
    canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes,
    parse_nano3_fixture_k230_monotonic_authority_image_profile,
    validate_nano3_fixture_k230_monotonic_authority_image_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_release import (
    Nano3FixtureK230MonotonicAuthorityImageQualification,
    Nano3FixtureK230MonotonicAuthorityImageReleaseError,
    parse_nano3_fixture_k230_monotonic_authority_image_qualification,
)
from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    Nano3FixtureK230ControllerDeploymentEnvelope,
    Nano3FixtureK230DeploymentProfileError,
    verify_nano3_fixture_k230_controller_deployment_envelope,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_profile import (
    Nano3FixtureK230AcquisitionProfile,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    Nano3FixtureMutationEndpointProfile,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-package.v11"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_MANIFEST_BYTES = 128 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES = 64 * 1024 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_CONFIG_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-runtime-config.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_SCHEMA = (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BACKEND_PROFILE_SCHEMA
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_POLICY_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-audit-policy.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_POLICY_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-credential-policy.v1"
)

_ARTIFACT_LAYOUT = (
    (
        "service_artifact",
        "/usr/libexec/dcent/nano3-k230-monotonic-authority",
        0o555,
    ),
    (
        "service_unit",
        "/usr/lib/systemd/system/dcent-nano3-k230-monotonic-authority.service",
        0o444,
    ),
    (
        "immutable_config",
        "/etc/dcent/nano3-k230-monotonic-authority.json",
        0o440,
    ),
    (
        "bootstrap_profile",
        "/etc/dcent/nano3-k230-monotonic-authority-bootstrap.json",
        0o440,
    ),
    (
        "image_profile",
        "/etc/dcent/nano3-k230-monotonic-authority-image.json",
        0o440,
    ),
    (
        "physical_qualification",
        "/usr/share/dcent/nano3-authority-image-qualification.json",
        0o444,
    ),
    ("ca_bundle", "/etc/dcent/pki/nano3-controller-ca.pem", 0o444),
    ("server_certificate", "/etc/dcent/pki/nano3-authority.pem", 0o444),
    ("audit_ca_bundle", "/etc/dcent/pki/nano3-audit-ca.pem", 0o444),
    (
        "audit_client_certificate",
        "/etc/dcent/pki/nano3-authority-audit-client.pem",
        0o444,
    ),
    (
        "hardware_adapter_artifact",
        "/usr/libexec/dcent/nano3-k230-authority-hardware",
        0o555,
    ),
    (
        "hardware_adapter_config",
        "/etc/dcent/nano3-k230-authority-hardware.json",
        0o440,
    ),
    (
        "audit_policy",
        "/etc/dcent/nano3-k230-authority-audit.json",
        0o440,
    ),
    (
        "credential_policy",
        "/etc/dcent/nano3-k230-authority-credentials.json",
        0o440,
    ),
    (
        "network_config",
        "/etc/systemd/network/10-dcent-nano3-authority.network",
        0o444,
    ),
)
_ARTIFACT_PURPOSES = tuple(item[0] for item in _ARTIFACT_LAYOUT)
_ARTIFACT_PATHS = {item[0]: item[1] for item in _ARTIFACT_LAYOUT}
_ARTIFACT_MODES = {item[0]: item[2] for item in _ARTIFACT_LAYOUT}
_MANIFEST_NAME = "manifest.json"
_SIGNATURE_NAME = "manifest.sig"
_PAYLOAD_PREFIX = "payload/"
_MAX_CLOCK = 0x7FFF_FFFF_FFFF_FFFF
_SERVICE_ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_MAC_ADDRESS = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_JOURNAL_ROOT = "/var/lib/dcent/nano3-k230-monotonic-authority"
_AUDIT_JOURNAL_ROOT = "/var/lib/dcent/nano3-k230-monotonic-authority-audit"
_SERVICE_UNIT_NAME = "dcent-nano3-k230-monotonic-authority.service"
_CREDENTIAL_DIRECTORY = f"/run/credentials/{_SERVICE_UNIT_NAME}"
_CREDENTIALS = {
    "deployment_trust_pin": "deployment-trust-pin",
    "server_private_key": "authority-server-private-key",
    "audit_client_private_key": "audit-client-private-key",
    "yubihsm_auth_private_key": (NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_AUTH_CREDENTIAL),
    "tpm2_nv_auth_value": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AUTH_CREDENTIAL,
}
_ENCRYPTED_CREDENTIAL_ROOT = "/etc/credstore.encrypted"
_AUDIT_ENDPOINT_PATH = "/v1/dcent/nano3/authority-audit"
_PACKAGE_ARCHIVE_PATH = "/usr/share/dcent/nano3-k230-monotonic-authority-package.ustar"


class Nano3FixtureK230MonotonicAuthorityPackageError(RuntimeError):
    """The independent authority package failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityArtifact:
    purpose: str
    install_path: str
    sha256: str
    size_bytes: int
    mode: int


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityPackageProfile:
    schema: str
    deployment_id: str
    deployment_revision: int
    controller_deployment_profile_sha256: str
    authority_id: str
    journal_generation_id: str
    authority_firmware_sha256: str
    authority_image_sha256: str
    authority_boot_chain_sha256: str
    journal_storage_identity_sha256: str
    service_account: str
    listen_ip: str
    controller_network_cidr: str
    network_interface_mac: str
    audit_route_gateway_ip: str
    counter_resource_id: str
    signer_resource_id: str
    trusted_time_source_id: str
    audit_sink_id: str
    audit_sink_key_id: str
    audit_sink_public_key: bytes
    audit_endpoint_url: str
    audit_network_cidr: str
    audit_tls_server_spki_sha256: str
    artifacts: Tuple[Nano3FixtureK230MonotonicAuthorityArtifact, ...]
    deployment_authority_key_id: str
    deployment_authority_public_key: bytes
    issued_at_utc: int
    verified_boot_required: bool = field(default=True, init=False)
    read_only_rootfs_required: bool = field(default=True, init=False)
    immutable_config_required: bool = field(default=True, init=False)
    dedicated_service_account_required: bool = field(default=True, init=False)
    non_exportable_signing_key_required: bool = field(default=True, init=False)
    hardware_counter_required: bool = field(default=True, init=False)
    rollback_protected_storage_required: bool = field(default=True, init=False)
    trusted_time_required: bool = field(default=True, init=False)
    durable_external_audit_required: bool = field(default=True, init=False)
    process_exclusive_required: bool = field(default=True, init=False)
    network_isolation_required: bool = field(default=True, init=False)
    supervised_fail_closed_required: bool = field(default=True, init=False)
    qualified_update_recovery_required: bool = field(default=True, init=False)
    authority_image_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    process_exclusive_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityPackageEnvelope:
    record_bytes: bytes
    signature: bytes
    profile: Nano3FixtureK230MonotonicAuthorityPackageProfile
    signature_verified: bool = field(default=True, init=False)
    authority_image_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityPackage:
    envelope: Nano3FixtureK230MonotonicAuthorityPackageEnvelope
    package_bytes: bytes
    payloads: Tuple[Tuple[str, bytes], ...]
    canonical_archive_verified: bool = field(default=True, init=False)
    installed_proven: bool = field(default=False, init=False)
    authority_image_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityLoadedPackage:
    package: Nano3FixtureK230MonotonicAuthorityPackage
    bootstrap: Nano3FixtureK230MonotonicAuthorityBootstrap
    external_trust_pin_verified: bool = field(default=True, init=False)
    installed_proven: bool = field(default=False, init=False)
    authority_image_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


Nano3FixtureK230MonotonicAuthorityPackageSigner = Callable[[bytes], bytes]


_PROFILE_FIELDS = frozenset(
    item.name for item in fields(Nano3FixtureK230MonotonicAuthorityPackageProfile)
)
_PROFILE_RUNTIME_FIELDS = frozenset(
    name for name in _PROFILE_FIELDS if name.endswith("_proven") or name.startswith("authorizes_")
)
_PROFILE_REQUIRED_FIELDS = frozenset(name for name in _PROFILE_FIELDS if name.endswith("_required"))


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
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority package canonicalization failed: {exc}"
        ) from exc
    if len(raw) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_MANIFEST_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package manifest exceeds its byte bound"
        )
    return raw


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(f"{context} must be a UUID") from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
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
        raise Nano3FixtureK230MonotonicAuthorityPackageError(f"{context} must be bounded ASCII")
    return value


def _network(listen_ip: object, controller_network_cidr: object) -> tuple[str, str]:
    if type(listen_ip) is not str or type(controller_network_cidr) is not str:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority listen IP and controller network must be strings"
        )
    try:
        address = ipaddress.ip_address(listen_ip)
        network = ipaddress.ip_network(controller_network_cidr, strict=True)
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority listen IP or controller network is invalid"
        ) from exc
    minimum_prefix = 24 if isinstance(network, ipaddress.IPv4Network) else 64
    if (
        str(address) != listen_ip
        or str(network) != controller_network_cidr
        or address.version != network.version
        or address.is_loopback
        or address.is_unspecified
        or not address.is_private
        or network.is_loopback
        or not network.is_private
        or network.prefixlen < minimum_prefix
        or address not in network
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority listen IP/controller network is not exact private isolation"
        )
    return listen_ip, controller_network_cidr


def _audit_network(endpoint_url: object, network_cidr: object) -> tuple[str, str]:
    if type(endpoint_url) is not str or type(network_cidr) is not str:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority audit endpoint/network must be strings"
        )
    try:
        parsed = urlsplit(endpoint_url)
        address = ipaddress.ip_address(parsed.hostname or "")
        network = ipaddress.ip_network(network_cidr, strict=True)
        port = parsed.port
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority audit endpoint or network is invalid"
        ) from exc
    minimum_prefix = 24 if isinstance(network, ipaddress.IPv4Network) else 64
    authority = f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"
    canonical = f"https://{authority}{_AUDIT_ENDPOINT_PATH}"
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path != _AUDIT_ENDPOINT_PATH
        or port is None
        or not 1 <= port <= 65535
        or endpoint_url != canonical
        or str(network) != network_cidr
        or address.version != network.version
        or address not in network
        or address.is_loopback
        or address.is_unspecified
        or address.is_link_local
        or address.is_multicast
        or not address.is_private
        or network.is_loopback
        or network.is_link_local
        or network.is_multicast
        or not network.is_private
        or network.prefixlen < minimum_prefix
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority audit endpoint/network is not exact private isolation"
        )
    return endpoint_url, network_cidr


def _site_network(
    *,
    listen_ip: object,
    controller_network_cidr: object,
    network_interface_mac: object,
    audit_route_gateway_ip: object,
    audit_endpoint_url: object,
    audit_network_cidr: object,
) -> tuple[str, str, str, str, str, str]:
    listen_ip, controller_network_cidr = _network(listen_ip, controller_network_cidr)
    audit_endpoint_url, audit_network_cidr = _audit_network(audit_endpoint_url, audit_network_cidr)
    if (
        type(network_interface_mac) is not str
        or _MAC_ADDRESS.fullmatch(network_interface_mac) is None
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority network interface MAC must be canonical lowercase"
        )
    mac_bytes = bytes.fromhex(network_interface_mac.replace(":", ""))
    if mac_bytes == b"\x00" * 6 or mac_bytes[0] & 1:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority network interface MAC must be exact nonzero unicast"
        )
    if type(audit_route_gateway_ip) is not str:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority audit route gateway must be a string"
        )
    try:
        controller_network = ipaddress.ip_network(controller_network_cidr, strict=True)
        audit_network = ipaddress.ip_network(audit_network_cidr, strict=True)
        gateway = ipaddress.ip_address(audit_route_gateway_ip)
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority audit route gateway is invalid"
        ) from exc
    listen_address = ipaddress.ip_address(listen_ip)
    if (
        str(gateway) != audit_route_gateway_ip
        or gateway.version != controller_network.version
        or audit_network.version != controller_network.version
        or controller_network.overlaps(audit_network)
        or gateway not in controller_network
        or gateway
        in {
            listen_address,
            controller_network.network_address,
            controller_network.broadcast_address,
        }
        or gateway.is_loopback
        or gateway.is_unspecified
        or gateway.is_link_local
        or gateway.is_multicast
        or not gateway.is_private
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority controller/audit route is not exact private isolation"
        )
    return (
        listen_ip,
        controller_network_cidr,
        network_interface_mac,
        audit_route_gateway_ip,
        audit_endpoint_url,
        audit_network_cidr,
    )


def _systemd_network(
    *,
    listen_ip: str,
    controller_network_cidr: str,
    network_interface_mac: str,
    audit_route_gateway_ip: str,
    audit_network_cidr: str,
) -> bytes:
    controller_network = ipaddress.ip_network(controller_network_cidr, strict=True)
    family = "ipv4" if controller_network.version == 4 else "ipv6"
    value = f"""[Match]
MACAddress={network_interface_mac}
Type=ether

[Link]
RequiredForOnline=yes
RequiredFamilyForOnline={family}
ActivationPolicy=up

[Network]
Address={listen_ip}/{controller_network.prefixlen}
DHCP=no
IPv6AcceptRA=no
IPv6SendRA=no
LinkLocalAddressing=no
LLDP=no
EmitLLDP=no
MulticastDNS=no
LLMNR=no
DNSDefaultRoute=no
IPForward=no
IPMasquerade=no

[Route]
Destination={audit_network_cidr}
Gateway={audit_route_gateway_ip}
GatewayOnLink=no
"""
    return value.encode("ascii")


def _verify_controller(
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    *,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> Nano3FixtureK230ControllerDeploymentEnvelope:
    if type(controller_deployment) is not Nano3FixtureK230ControllerDeploymentEnvelope:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "exact signed controller deployment is required"
        )
    try:
        return verify_nano3_fixture_k230_controller_deployment_envelope(
            record_bytes=controller_deployment.record_bytes,
            signature=controller_deployment.signature,
            expected_profile=controller_deployment.profile,
            endpoint_profile=endpoint_profile,
            acquisition_profile=acquisition_profile,
        )
    except Nano3FixtureK230DeploymentProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"controller deployment failed closed: {exc}"
        ) from exc


def _systemd_unit(
    *,
    service_account: str,
    controller_network_cidr: str,
    audit_network_cidr: str,
) -> bytes:
    value = f"""[Unit]
Description=DCENT Nano 3 independent monotonic authority
After=local-fs.target network-online.target systemd-networkd-wait-online.service yubihsm-connector.service ptp4l-nano3-authority.service
Wants=network-online.target
Requires=systemd-networkd.service systemd-networkd-wait-online.service yubihsm-connector.service ptp4l-nano3-authority.service

[Service]
Type=exec
User={service_account}
Group={service_account}
UMask=0027
WorkingDirectory=/
ExecStart=/usr/libexec/dcent/nano3-k230-monotonic-authority --config /etc/dcent/nano3-k230-monotonic-authority.json
LoadCredentialEncrypted={_CREDENTIALS["deployment_trust_pin"]}:{_ENCRYPTED_CREDENTIAL_ROOT}/dcent-nano3-authority-deployment-trust-pin.cred
LoadCredentialEncrypted={_CREDENTIALS["server_private_key"]}:{_ENCRYPTED_CREDENTIAL_ROOT}/dcent-nano3-authority-server-private-key.cred
LoadCredentialEncrypted={_CREDENTIALS["audit_client_private_key"]}:{_ENCRYPTED_CREDENTIAL_ROOT}/dcent-nano3-authority-audit-client-private-key.cred
LoadCredentialEncrypted={_CREDENTIALS["yubihsm_auth_private_key"]}:{_ENCRYPTED_CREDENTIAL_ROOT}/dcent-nano3-authority-yubihsm-auth-private-key.cred
LoadCredentialEncrypted={_CREDENTIALS["tpm2_nv_auth_value"]}:{_ENCRYPTED_CREDENTIAL_ROOT}/dcent-nano3-authority-tpm2-nv-auth-value.cred
Restart=on-failure
RestartSec=5s
TimeoutStartSec=30s
TimeoutStopSec=15s
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=no
DevicePolicy=closed
DeviceAllow=/dev/tpmrm0 rw
DeviceAllow=/dev/ptp0 r
ProtectSystem=strict
ProtectHome=yes
ProtectHostname=yes
ProtectClock=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
IPAddressDeny=any
IPAddressAllow=127.0.0.1/32
IPAddressAllow={controller_network_cidr}
IPAddressAllow={audit_network_cidr}
ReadWritePaths={_JOURNAL_ROOT} {_AUDIT_JOURNAL_ROOT}
ReadOnlyPaths=/etc/dcent /etc/credstore.encrypted /usr/libexec/dcent {_PACKAGE_ARCHIVE_PATH} /run/ptp4l.nano3-authority

[Install]
WantedBy=multi-user.target
"""
    return value.encode("ascii")


def verify_nano3_fixture_k230_monotonic_authority_physical_qualification(
    qualification_bytes: bytes,
    *,
    authority_image_profile: Nano3FixtureK230MonotonicAuthorityImageProfile,
) -> Nano3FixtureK230MonotonicAuthorityImageQualification:
    try:
        qualification = (
            parse_nano3_fixture_k230_monotonic_authority_image_qualification(
                qualification_bytes
            )
        )
    except Nano3FixtureK230MonotonicAuthorityImageReleaseError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority physical qualification failed closed: {exc}"
        ) from exc
    if (
        hashlib.sha256(qualification_bytes).hexdigest()
        != authority_image_profile.physical_qualification_sha256
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority physical qualification digest differs from the image profile"
        )
    if (
        qualification.image_profile_id != authority_image_profile.image_profile_id
        or qualification.image_profile_revision
        != authority_image_profile.image_profile_revision
        or qualification.authority_id != authority_image_profile.authority_id
        or qualification.journal_generation_id
        != authority_image_profile.journal_generation_id
        or qualification.authority_firmware_sha256
        != authority_image_profile.authority_firmware_sha256
        or qualification.journal_storage_identity_sha256
        != authority_image_profile.journal_storage_identity_sha256
        or qualification.secure_boot_pk_sha256
        != authority_image_profile.secure_boot_pk_sha256
        or qualification.secure_boot_kek_sha256
        != authority_image_profile.secure_boot_kek_sha256
        or qualification.secure_boot_db_sha256
        != authority_image_profile.secure_boot_db_sha256
        or qualification.tpm2_ak_name_hex != authority_image_profile.tpm2_ak_name_hex
        or qualification.tpm2_ak_public_key_spki_der
        != authority_image_profile.tpm2_ak_public_key_spki_der
        or qualification.tpm2_ak_key_id != authority_image_profile.tpm2_ak_key_id
        or qualification.baseline_pcrs != authority_image_profile.baseline_pcrs
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority physical qualification differs from the image profile"
        )
    return qualification


def build_nano3_fixture_k230_monotonic_authority_package_payloads(
    *,
    service_artifact: bytes,
    bootstrap_envelope_bytes: bytes,
    ca_bundle: bytes,
    server_certificate: bytes,
    audit_ca_bundle: bytes,
    audit_client_certificate: bytes,
    hardware_adapter_artifact: bytes,
    hardware_backend_profile: Nano3FixtureK230MonotonicAuthorityBackendProfile,
    authority_image_profile: Nano3FixtureK230MonotonicAuthorityImageProfile,
    physical_qualification_bytes: bytes,
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    package_deployment_id: str,
    package_deployment_revision: int,
    service_account: str,
    listen_ip: str,
    controller_network_cidr: str,
    network_interface_mac: str,
    audit_route_gateway_ip: str,
    audit_sink_id: str,
    audit_sink_key_id: str,
    audit_sink_public_key: bytes,
    audit_endpoint_url: str,
    audit_network_cidr: str,
    audit_tls_server_spki_sha256: str,
) -> dict[str, bytes]:
    """Build exact hardened unit/config payloads around site-supplied binaries/TLS."""

    controller = _verify_controller(
        controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    try:
        reconstructed = parse_nano3_fixture_k230_monotonic_authority_bootstrap_envelope(
            envelope_bytes=bootstrap_envelope_bytes,
            pinned_deployment_authority_public_key=(
                controller.profile.deployment_authority_public_key
            ),
            expected_package_deployment_id=package_deployment_id,
            expected_package_deployment_revision=package_deployment_revision,
        )
    except Nano3FixtureK230MonotonicAuthorityBootstrapError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority bootstrap failed closed: {exc}"
        ) from exc
    if (
        reconstructed.controller_deployment != controller
        or reconstructed.endpoint_profile != endpoint_profile
        or reconstructed.acquisition_profile != acquisition_profile
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority bootstrap profiles differ from package inputs"
        )
    if type(service_account) is not str or _SERVICE_ACCOUNT.fullmatch(service_account) is None:
        raise Nano3FixtureK230MonotonicAuthorityPackageError("authority service account is invalid")
    (
        listen_ip,
        controller_network_cidr,
        network_interface_mac,
        audit_route_gateway_ip,
        audit_endpoint_url,
        audit_network_cidr,
    ) = _site_network(
        listen_ip=listen_ip,
        controller_network_cidr=controller_network_cidr,
        network_interface_mac=network_interface_mac,
        audit_route_gateway_ip=audit_route_gateway_ip,
        audit_endpoint_url=audit_endpoint_url,
        audit_network_cidr=audit_network_cidr,
    )
    authority = controller.profile.monotonic_authority
    try:
        hardware_backend_profile = validate_nano3_fixture_k230_monotonic_authority_backend_profile(
            hardware_backend_profile
        )
    except Nano3FixtureK230MonotonicAuthorityBackendProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority hardware backend failed closed: {exc}"
        ) from exc
    if (
        hardware_backend_profile.authority_id != authority.authority_id
        or hardware_backend_profile.journal_generation_id
        != controller.profile.journal_generation_id
        or hardware_backend_profile.authority_public_key != authority.authority_public_key
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority hardware backend differs from the controller deployment"
        )
    try:
        authority_image_profile = validate_nano3_fixture_k230_monotonic_authority_image_profile(
            authority_image_profile
        )
    except Nano3FixtureK230MonotonicAuthorityImageProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority image profile failed closed: {exc}"
        ) from exc
    if (
        authority_image_profile.authority_id != authority.authority_id
        or authority_image_profile.journal_generation_id != controller.profile.journal_generation_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority image profile differs from the controller deployment"
        )
    verify_nano3_fixture_k230_monotonic_authority_physical_qualification(
        physical_qualification_bytes,
        authority_image_profile=authority_image_profile,
    )
    counter_resource_id = hardware_backend_profile.counter_resource_id
    signer_resource_id = hardware_backend_profile.signer_resource_id
    trusted_time_source_id = hardware_backend_profile.trusted_time_source_id
    for value, context in (
        (counter_resource_id, "counter resource ID"),
        (signer_resource_id, "signer resource ID"),
        (trusted_time_source_id, "trusted time source ID"),
        (audit_sink_id, "audit sink ID"),
        (audit_sink_key_id, "audit sink key ID"),
    ):
        _identifier(value, context)
    _sha256(audit_tls_server_spki_sha256, "audit TLS server SPKI")
    if type(audit_sink_public_key) is not bytes or len(audit_sink_public_key) != 32:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "audit sink public key must be exactly 32 immutable bytes"
        )
    if audit_sink_key_id != "ed25519-sha256:" + hashlib.sha256(audit_sink_public_key).hexdigest():
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "audit sink key ID differs from its public key"
        )
    supplied = {
        "service_artifact": service_artifact,
        "bootstrap_profile": bootstrap_envelope_bytes,
        "ca_bundle": ca_bundle,
        "server_certificate": server_certificate,
        "audit_ca_bundle": audit_ca_bundle,
        "audit_client_certificate": audit_client_certificate,
        "hardware_adapter_artifact": hardware_adapter_artifact,
    }
    for purpose, payload in supplied.items():
        if (
            type(payload) is not bytes
            or not payload
            or len(payload) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_ARTIFACT_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                f"authority {purpose} payload is invalid or oversized"
            )
    controller_sha = hashlib.sha256(controller.record_bytes).hexdigest()
    immutable_config = _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_CONFIG_SCHEMA,
            "controller_deployment_profile_sha256": controller_sha,
            "authority_id": authority.authority_id,
            "journal_generation_id": controller.profile.journal_generation_id,
            "endpoint_url": authority.endpoint_url,
            "listen_ip": listen_ip,
            "controller_network_cidr": controller_network_cidr,
            "service_account": service_account,
            "journal_root": _JOURNAL_ROOT,
            "audit_journal_root": _AUDIT_JOURNAL_ROOT,
            "package_archive_path": _PACKAGE_ARCHIVE_PATH,
            "paths": {
                purpose: _ARTIFACT_PATHS[purpose]
                for purpose in (
                    "ca_bundle",
                    "server_certificate",
                    "audit_ca_bundle",
                    "audit_client_certificate",
                    "bootstrap_profile",
                    "image_profile",
                    "physical_qualification",
                    "hardware_adapter_artifact",
                    "hardware_adapter_config",
                    "audit_policy",
                    "credential_policy",
                )
            },
            "credential_names": dict(_CREDENTIALS),
            "credential_directory": _CREDENTIAL_DIRECTORY,
            "hardware": {
                "counter_resource_id": counter_resource_id,
                "signer_resource_id": signer_resource_id,
            },
            "trusted_time_source_id": trusted_time_source_id,
            "audit_sink_id": audit_sink_id,
            "audit_sink_key_id": audit_sink_key_id,
            "audit_sink_public_key_hex": audit_sink_public_key.hex(),
            "audit_endpoint_url": audit_endpoint_url,
            "audit_network_cidr": audit_network_cidr,
            "audit_tls_server_spki_sha256": audit_tls_server_spki_sha256,
            "requirements": {
                "tls_1_3_mtls": True,
                "process_exclusive": True,
                "fail_closed_audit": True,
                "read_only_configuration": True,
            },
            "claims": {
                "deployed_authority_proven": False,
                "hardware_counter_proven": False,
                "production_key_custody_proven": False,
                "authorizes_device_contact": False,
                "authorizes_mutation": False,
            },
        }
    )
    hardware_config = canonical_nano3_fixture_k230_monotonic_authority_backend_profile_bytes(
        hardware_backend_profile
    )
    audit_policy = _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_POLICY_SCHEMA,
            "authority_id": authority.authority_id,
            "journal_generation_id": controller.profile.journal_generation_id,
            "audit_sink_id": audit_sink_id,
            "audit_sink_key_id": audit_sink_key_id,
            "audit_sink_public_key_hex": audit_sink_public_key.hex(),
            "endpoint_url": audit_endpoint_url,
            "network_cidr": audit_network_cidr,
            "tls_server_spki_sha256": audit_tls_server_spki_sha256,
            "client_certificate_sha256": hashlib.sha256(audit_client_certificate).hexdigest(),
            "required_events": list(NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENTS),
            "append_only": True,
            "fail_closed": True,
            "secrets_forbidden": True,
            "claims": {
                "durable_external_audit_proven": False,
                "authorizes_device_contact": False,
                "authorizes_mutation": False,
            },
        }
    )
    credential_policy = _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_POLICY_SCHEMA,
            "service_unit": _SERVICE_UNIT_NAME,
            "credential_directory": _CREDENTIAL_DIRECTORY,
            "credentials": {
                "deployment_trust_pin": {
                    "name": _CREDENTIALS["deployment_trust_pin"],
                    "encrypted_source_path": (
                        f"{_ENCRYPTED_CREDENTIAL_ROOT}/"
                        "dcent-nano3-authority-deployment-trust-pin.cred"
                    ),
                    "runtime_path": (
                        f"{_CREDENTIAL_DIRECTORY}/{_CREDENTIALS['deployment_trust_pin']}"
                    ),
                    "exact_size_bytes": 32,
                },
                "server_private_key": {
                    "name": _CREDENTIALS["server_private_key"],
                    "encrypted_source_path": (
                        f"{_ENCRYPTED_CREDENTIAL_ROOT}/"
                        "dcent-nano3-authority-server-private-key.cred"
                    ),
                    "runtime_path": (
                        f"{_CREDENTIAL_DIRECTORY}/{_CREDENTIALS['server_private_key']}"
                    ),
                    "public_certificate_sha256": hashlib.sha256(server_certificate).hexdigest(),
                    "maximum_size_bytes": 16 * 1024,
                },
                "audit_client_private_key": {
                    "name": _CREDENTIALS["audit_client_private_key"],
                    "encrypted_source_path": (
                        f"{_ENCRYPTED_CREDENTIAL_ROOT}/"
                        "dcent-nano3-authority-audit-client-private-key.cred"
                    ),
                    "runtime_path": (
                        f"{_CREDENTIAL_DIRECTORY}/{_CREDENTIALS['audit_client_private_key']}"
                    ),
                    "public_certificate_sha256": hashlib.sha256(
                        audit_client_certificate
                    ).hexdigest(),
                    "maximum_size_bytes": 16 * 1024,
                },
                "yubihsm_auth_private_key": {
                    "name": _CREDENTIALS["yubihsm_auth_private_key"],
                    "encrypted_source_path": (
                        f"{_ENCRYPTED_CREDENTIAL_ROOT}/"
                        "dcent-nano3-authority-yubihsm-auth-private-key.cred"
                    ),
                    "runtime_path": (
                        f"{_CREDENTIAL_DIRECTORY}/{_CREDENTIALS['yubihsm_auth_private_key']}"
                    ),
                    "algorithm": "p256-asymmetric-yubihsm-authentication",
                    "public_key_spki_sha256": (
                        hardware_backend_profile.yubihsm_auth_private_key_spki_sha256
                    ),
                    "maximum_size_bytes": 16 * 1024,
                },
                "tpm2_nv_auth_value": {
                    "name": _CREDENTIALS["tpm2_nv_auth_value"],
                    "encrypted_source_path": (
                        f"{_ENCRYPTED_CREDENTIAL_ROOT}/"
                        "dcent-nano3-authority-tpm2-nv-auth-value.cred"
                    ),
                    "runtime_path": (
                        f"{_CREDENTIAL_DIRECTORY}/{_CREDENTIALS['tpm2_nv_auth_value']}"
                    ),
                    "sha256": hardware_backend_profile.tpm2_nv_auth_value_sha256,
                    "exact_size_bytes": 32,
                },
            },
            "requirements": {
                "load_credential_encrypted": True,
                "tpm2_or_host_bound_encryption": True,
                "runtime_read_only": True,
                "private_keys_absent_from_package": True,
                "private_keys_absent_from_environment": True,
                "startup_refuses_missing_or_mismatched_credentials": True,
            },
            "claims": {
                "credentials_provisioned": False,
                "production_key_custody_proven": False,
                "authorizes_device_contact": False,
                "authorizes_mutation": False,
            },
        }
    )
    return {
        "service_artifact": service_artifact,
        "service_unit": _systemd_unit(
            service_account=service_account,
            controller_network_cidr=controller_network_cidr,
            audit_network_cidr=audit_network_cidr,
        ),
        "immutable_config": immutable_config,
        "bootstrap_profile": bootstrap_envelope_bytes,
        "image_profile": (
            canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes(
                authority_image_profile
            )
        ),
        "physical_qualification": physical_qualification_bytes,
        "ca_bundle": ca_bundle,
        "server_certificate": server_certificate,
        "audit_ca_bundle": audit_ca_bundle,
        "audit_client_certificate": audit_client_certificate,
        "hardware_adapter_artifact": hardware_adapter_artifact,
        "hardware_adapter_config": hardware_config,
        "audit_policy": audit_policy,
        "credential_policy": credential_policy,
        "network_config": _systemd_network(
            listen_ip=listen_ip,
            controller_network_cidr=controller_network_cidr,
            network_interface_mac=network_interface_mac,
            audit_route_gateway_ip=audit_route_gateway_ip,
            audit_network_cidr=audit_network_cidr,
        ),
    }


def build_nano3_fixture_k230_monotonic_authority_artifacts(
    payloads: Mapping[str, bytes],
) -> Tuple[Nano3FixtureK230MonotonicAuthorityArtifact, ...]:
    """Bind the exact fixed-purpose package payloads without writing them."""

    if type(payloads) is not dict or tuple(payloads) != _ARTIFACT_PURPOSES:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package payloads must use the exact ordered purpose set"
        )
    result = []
    total = 0
    for purpose in _ARTIFACT_PURPOSES:
        payload = payloads[purpose]
        if (
            type(payload) is not bytes
            or not payload
            or len(payload) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_ARTIFACT_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                f"authority {purpose} payload is invalid or oversized"
            )
        total += len(payload)
        result.append(
            Nano3FixtureK230MonotonicAuthorityArtifact(
                purpose=purpose,
                install_path=_ARTIFACT_PATHS[purpose],
                sha256=hashlib.sha256(payload).hexdigest(),
                size_bytes=len(payload),
                mode=_ARTIFACT_MODES[purpose],
            )
        )
    if total > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES // 2:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package payload total exceeds its byte bound"
        )
    return tuple(result)


def validate_nano3_fixture_k230_monotonic_authority_package_profile(
    profile: Nano3FixtureK230MonotonicAuthorityPackageProfile,
    *,
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> Nano3FixtureK230MonotonicAuthorityPackageProfile:
    """Validate one exact authority deployment against the controller contract."""

    if type(profile) is not Nano3FixtureK230MonotonicAuthorityPackageProfile:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "exact monotonic authority package profile is required"
        )
    controller = _verify_controller(
        controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    expected_controller_sha = hashlib.sha256(controller.record_bytes).hexdigest()
    if profile.schema != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "monotonic authority package schema mismatch"
        )
    _uuid(profile.deployment_id, "authority package deployment ID")
    if (
        type(profile.deployment_revision) is not int
        or not 1 <= profile.deployment_revision <= 0xFFFF
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package deployment revision is invalid"
        )
    for value, context in (
        (profile.controller_deployment_profile_sha256, "controller deployment profile"),
        (profile.authority_firmware_sha256, "authority firmware"),
        (profile.authority_image_sha256, "authority image"),
        (profile.authority_boot_chain_sha256, "authority boot chain"),
        (profile.journal_storage_identity_sha256, "authority journal storage identity"),
    ):
        _sha256(value, context)
    for value, context in (
        (profile.authority_id, "authority ID"),
        (profile.counter_resource_id, "counter resource ID"),
        (profile.signer_resource_id, "signer resource ID"),
        (profile.trusted_time_source_id, "trusted time source ID"),
        (profile.audit_sink_id, "audit sink ID"),
        (profile.audit_sink_key_id, "audit sink key ID"),
        (profile.deployment_authority_key_id, "deployment authority key ID"),
    ):
        _identifier(value, context)
    _uuid(profile.journal_generation_id, "authority journal generation ID")
    _site_network(
        listen_ip=profile.listen_ip,
        controller_network_cidr=profile.controller_network_cidr,
        network_interface_mac=profile.network_interface_mac,
        audit_route_gateway_ip=profile.audit_route_gateway_ip,
        audit_endpoint_url=profile.audit_endpoint_url,
        audit_network_cidr=profile.audit_network_cidr,
    )
    _sha256(profile.audit_tls_server_spki_sha256, "audit TLS server SPKI")
    if type(profile.audit_sink_public_key) is not bytes or len(profile.audit_sink_public_key) != 32:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority audit sink public key must be exactly 32 immutable bytes"
        )
    expected_audit_key_id = (
        "ed25519-sha256:" + hashlib.sha256(profile.audit_sink_public_key).hexdigest()
    )
    if profile.audit_sink_key_id != expected_audit_key_id:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority audit sink key ID differs from its public key"
        )
    if (
        type(profile.service_account) is not str
        or _SERVICE_ACCOUNT.fullmatch(profile.service_account) is None
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError("authority service account is invalid")
    if type(profile.issued_at_utc) is not int or not 1 <= profile.issued_at_utc <= _MAX_CLOCK:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package issue time is invalid"
        )
    expected_key = controller.profile.deployment_authority_public_key
    expected_key_id = controller.profile.deployment_authority_key_id
    authority = controller.profile.monotonic_authority
    if (
        profile.controller_deployment_profile_sha256 != expected_controller_sha
        or profile.authority_id != authority.authority_id
        or profile.journal_generation_id != controller.profile.journal_generation_id
        or profile.deployment_authority_key_id != expected_key_id
        or profile.deployment_authority_public_key != expected_key
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package identities differ from the controller deployment"
        )
    if type(profile.artifacts) is not tuple or len(profile.artifacts) != len(_ARTIFACT_LAYOUT):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package artifact set is incomplete"
        )
    total = 0
    for artifact, (purpose, install_path, mode) in zip(profile.artifacts, _ARTIFACT_LAYOUT):
        if type(artifact) is not Nano3FixtureK230MonotonicAuthorityArtifact:
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                "authority package artifact is not exact"
            )
        if (
            artifact.purpose != purpose
            or artifact.install_path != install_path
            or artifact.mode != mode
        ):
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                "authority package artifact layout differs"
            )
        _sha256(artifact.sha256, f"authority {purpose}")
        if (
            type(artifact.size_bytes) is not int
            or not 1
            <= artifact.size_bytes
            <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_ARTIFACT_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                f"authority {purpose} size is invalid"
            )
        total += artifact.size_bytes
    if total > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES // 2:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package artifact total exceeds its byte bound"
        )
    if set(item.name for item in fields(profile)) != _PROFILE_FIELDS:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package profile fields differ"
        )
    if not all(getattr(profile, name) is True for name in _PROFILE_REQUIRED_FIELDS):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package requirements are not exact"
        )
    if any(getattr(profile, name) for name in _PROFILE_RUNTIME_FIELDS):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package profile contains runtime claims"
        )
    return profile


def _artifact_mapping(
    artifact: Nano3FixtureK230MonotonicAuthorityArtifact,
) -> dict[str, object]:
    return {
        "purpose": artifact.purpose,
        "install_path": artifact.install_path,
        "sha256": artifact.sha256,
        "size_bytes": artifact.size_bytes,
        "mode": format(artifact.mode, "04o"),
    }


def _profile_mapping(
    profile: Nano3FixtureK230MonotonicAuthorityPackageProfile,
) -> dict[str, object]:
    return {
        "schema": profile.schema,
        "deployment_id": profile.deployment_id,
        "deployment_revision": profile.deployment_revision,
        "issued_at_utc": profile.issued_at_utc,
        "controller_deployment_profile_sha256": (profile.controller_deployment_profile_sha256),
        "authority": {
            "authority_id": profile.authority_id,
            "journal_generation_id": profile.journal_generation_id,
            "firmware_sha256": profile.authority_firmware_sha256,
            "image_sha256": profile.authority_image_sha256,
            "boot_chain_sha256": profile.authority_boot_chain_sha256,
            "journal_storage_identity_sha256": profile.journal_storage_identity_sha256,
            "service_account": profile.service_account,
            "listen_ip": profile.listen_ip,
            "controller_network_cidr": profile.controller_network_cidr,
            "network_interface_mac": profile.network_interface_mac,
            "audit_route_gateway_ip": profile.audit_route_gateway_ip,
        },
        "hardware": {
            "counter_resource_id": profile.counter_resource_id,
            "signer_resource_id": profile.signer_resource_id,
            "trusted_time_source_id": profile.trusted_time_source_id,
            "audit_sink_id": profile.audit_sink_id,
            "audit_sink_key_id": profile.audit_sink_key_id,
            "audit_sink_public_key_hex": profile.audit_sink_public_key.hex(),
            "audit_endpoint_url": profile.audit_endpoint_url,
            "audit_network_cidr": profile.audit_network_cidr,
            "audit_tls_server_spki_sha256": profile.audit_tls_server_spki_sha256,
        },
        "artifacts": [_artifact_mapping(item) for item in profile.artifacts],
        "deployment_authority": {
            "algorithm": "ed25519",
            "key_id": profile.deployment_authority_key_id,
            "public_key_sha256": hashlib.sha256(
                profile.deployment_authority_public_key
            ).hexdigest(),
            "detached": True,
        },
        "requirements": {
            "verified_boot": profile.verified_boot_required,
            "read_only_rootfs": profile.read_only_rootfs_required,
            "immutable_config": profile.immutable_config_required,
            "dedicated_service_account": profile.dedicated_service_account_required,
            "non_exportable_signing_key": profile.non_exportable_signing_key_required,
            "hardware_counter": profile.hardware_counter_required,
            "rollback_protected_storage": profile.rollback_protected_storage_required,
            "trusted_time": profile.trusted_time_required,
            "durable_external_audit": profile.durable_external_audit_required,
            "process_exclusive": profile.process_exclusive_required,
            "network_isolation": profile.network_isolation_required,
            "supervised_fail_closed": profile.supervised_fail_closed_required,
            "qualified_update_recovery": profile.qualified_update_recovery_required,
        },
    }


def canonical_nano3_fixture_k230_monotonic_authority_package_profile_bytes(
    profile: Nano3FixtureK230MonotonicAuthorityPackageProfile,
    *,
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> bytes:
    validated = validate_nano3_fixture_k230_monotonic_authority_package_profile(
        profile,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    return _canonical(_profile_mapping(validated))


def build_nano3_fixture_k230_monotonic_authority_package_envelope(
    *,
    profile: Nano3FixtureK230MonotonicAuthorityPackageProfile,
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    signer: object,
) -> Nano3FixtureK230MonotonicAuthorityPackageEnvelope:
    record_bytes = canonical_nano3_fixture_k230_monotonic_authority_package_profile_bytes(
        profile,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    if not callable(signer):
        raise Nano3FixtureK230MonotonicAuthorityPackageError("authority package signer is required")
    try:
        signature = signer(record_bytes)
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority package signing failed: {exc}"
        ) from exc
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package signature must be exactly 64 immutable bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(profile.deployment_authority_public_key).verify(
            signature, record_bytes
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package failed signature self-verification"
        ) from exc
    return Nano3FixtureK230MonotonicAuthorityPackageEnvelope(
        record_bytes=record_bytes,
        signature=signature,
        profile=profile,
    )


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                "authority package manifest contains duplicate JSON keys"
            )
        result[key] = value
    return result


def _manifest_mapping(value: object, context: str) -> dict[str, object]:
    if type(value) is not dict:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(f"{context} must be an exact object")
    return value


def _manifest_keys(value: Mapping[str, object], expected: set[str], context: str) -> None:
    if set(value) != expected:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"{context} has unknown or missing fields"
        )


def _manifest_string(value: object, context: str, maximum: int = 512) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= maximum
        or not value.isascii()
        or value != value.strip()
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"{context} must be bounded canonical ASCII"
        )
    return value


def _parse_signed_package_profile(
    record_bytes: bytes,
    *,
    pinned_deployment_authority_public_key: bytes,
) -> Nano3FixtureK230MonotonicAuthorityPackageProfile:
    if (
        type(record_bytes) is not bytes
        or not 0 < len(record_bytes) <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_MANIFEST_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package manifest bytes are invalid or oversized"
        )
    try:
        item = json.loads(record_bytes.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicAuthorityPackageError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority package manifest is invalid JSON: {exc}"
        ) from exc
    if type(item) is not dict or _canonical(item) != record_bytes:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package manifest is not canonical ASCII JSON"
        )
    _manifest_keys(
        item,
        {
            "schema",
            "deployment_id",
            "deployment_revision",
            "issued_at_utc",
            "controller_deployment_profile_sha256",
            "authority",
            "hardware",
            "artifacts",
            "deployment_authority",
            "requirements",
        },
        "authority package manifest",
    )
    if item["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "monotonic authority package schema mismatch"
        )
    authority = _manifest_mapping(item["authority"], "authority package identity")
    hardware = _manifest_mapping(item["hardware"], "authority package hardware")
    deployment_authority = _manifest_mapping(
        item["deployment_authority"], "authority package deployment authority"
    )
    requirements = _manifest_mapping(item["requirements"], "authority package requirements")
    _manifest_keys(
        authority,
        {
            "authority_id",
            "journal_generation_id",
            "firmware_sha256",
            "image_sha256",
            "boot_chain_sha256",
            "journal_storage_identity_sha256",
            "service_account",
            "listen_ip",
            "controller_network_cidr",
            "network_interface_mac",
            "audit_route_gateway_ip",
        },
        "authority package identity",
    )
    _manifest_keys(
        hardware,
        {
            "counter_resource_id",
            "signer_resource_id",
            "trusted_time_source_id",
            "audit_sink_id",
            "audit_sink_key_id",
            "audit_sink_public_key_hex",
            "audit_endpoint_url",
            "audit_network_cidr",
            "audit_tls_server_spki_sha256",
        },
        "authority package hardware",
    )
    _manifest_keys(
        deployment_authority,
        {"algorithm", "key_id", "public_key_sha256", "detached"},
        "authority package deployment authority",
    )
    required_names = {
        "verified_boot",
        "read_only_rootfs",
        "immutable_config",
        "dedicated_service_account",
        "non_exportable_signing_key",
        "hardware_counter",
        "rollback_protected_storage",
        "trusted_time",
        "durable_external_audit",
        "process_exclusive",
        "network_isolation",
        "supervised_fail_closed",
        "qualified_update_recovery",
    }
    _manifest_keys(requirements, required_names, "authority package requirements")
    if any(requirements[name] is not True for name in required_names):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package manifest requirements are not exact true"
        )
    if (
        deployment_authority["algorithm"] != "ed25519"
        or deployment_authority["detached"] is not True
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package deployment signature mode differs"
        )
    pinned_sha = hashlib.sha256(pinned_deployment_authority_public_key).hexdigest()
    pinned_key_id = "ed25519-sha256:" + pinned_sha
    if (
        _sha256(
            deployment_authority["public_key_sha256"],
            "authority package deployment public key",
        )
        != pinned_sha
        or _manifest_string(
            deployment_authority["key_id"],
            "authority package deployment key ID",
            128,
        )
        != pinned_key_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package deployment key differs from external trust pin"
        )
    artifacts_raw = item["artifacts"]
    if type(artifacts_raw) is not list or len(artifacts_raw) != len(_ARTIFACT_LAYOUT):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package artifact set is incomplete"
        )
    artifacts = []
    for raw, (purpose, install_path, mode) in zip(artifacts_raw, _ARTIFACT_LAYOUT):
        artifact = _manifest_mapping(raw, f"authority {purpose} artifact")
        _manifest_keys(
            artifact,
            {"purpose", "install_path", "sha256", "size_bytes", "mode"},
            f"authority {purpose} artifact",
        )
        mode_text = _manifest_string(artifact["mode"], f"authority {purpose} mode", 4)
        try:
            parsed_mode = int(mode_text, 8)
        except ValueError as exc:
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                f"authority {purpose} mode is invalid"
            ) from exc
        if (
            artifact["purpose"] != purpose
            or artifact["install_path"] != install_path
            or mode_text != format(mode, "04o")
            or parsed_mode != mode
        ):
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                "authority package artifact layout differs"
            )
        size = artifact["size_bytes"]
        if (
            type(size) is not int
            or not 1 <= size <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_ARTIFACT_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                f"authority {purpose} size is invalid"
            )
        artifacts.append(
            Nano3FixtureK230MonotonicAuthorityArtifact(
                purpose=purpose,
                install_path=install_path,
                sha256=_sha256(artifact["sha256"], f"authority {purpose}"),
                size_bytes=size,
                mode=mode,
            )
        )
    revision = item["deployment_revision"]
    issued = item["issued_at_utc"]
    if type(revision) is not int or not 1 <= revision <= 0xFFFF:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package deployment revision is invalid"
        )
    if type(issued) is not int or not 1 <= issued <= _MAX_CLOCK:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package issue time is invalid"
        )
    service_account = _manifest_string(
        authority["service_account"], "authority service account", 32
    )
    if _SERVICE_ACCOUNT.fullmatch(service_account) is None:
        raise Nano3FixtureK230MonotonicAuthorityPackageError("authority service account is invalid")
    audit_public_hex = _manifest_string(
        hardware["audit_sink_public_key_hex"], "audit sink public key", 64
    )
    try:
        audit_public_key = bytes.fromhex(audit_public_hex)
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority audit sink public key is invalid"
        ) from exc
    if len(audit_public_key) != 32 or audit_public_hex != audit_public_key.hex():
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority audit sink public key is not canonical"
        )
    (
        listen_ip,
        controller_network_cidr,
        network_interface_mac,
        audit_route_gateway_ip,
        audit_endpoint_url,
        audit_network_cidr,
    ) = _site_network(
        listen_ip=authority["listen_ip"],
        controller_network_cidr=authority["controller_network_cidr"],
        network_interface_mac=authority["network_interface_mac"],
        audit_route_gateway_ip=authority["audit_route_gateway_ip"],
        audit_endpoint_url=hardware["audit_endpoint_url"],
        audit_network_cidr=hardware["audit_network_cidr"],
    )
    return Nano3FixtureK230MonotonicAuthorityPackageProfile(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_SCHEMA,
        deployment_id=_uuid(item["deployment_id"], "authority package deployment ID"),
        deployment_revision=revision,
        controller_deployment_profile_sha256=_sha256(
            item["controller_deployment_profile_sha256"],
            "controller deployment profile",
        ),
        authority_id=_identifier(authority["authority_id"], "authority ID"),
        journal_generation_id=_uuid(
            authority["journal_generation_id"], "authority journal generation ID"
        ),
        authority_firmware_sha256=_sha256(authority["firmware_sha256"], "authority firmware"),
        authority_image_sha256=_sha256(authority["image_sha256"], "authority image"),
        authority_boot_chain_sha256=_sha256(authority["boot_chain_sha256"], "authority boot chain"),
        journal_storage_identity_sha256=_sha256(
            authority["journal_storage_identity_sha256"],
            "authority journal storage identity",
        ),
        service_account=service_account,
        listen_ip=listen_ip,
        controller_network_cidr=controller_network_cidr,
        network_interface_mac=network_interface_mac,
        audit_route_gateway_ip=audit_route_gateway_ip,
        counter_resource_id=_identifier(hardware["counter_resource_id"], "counter resource ID"),
        signer_resource_id=_identifier(hardware["signer_resource_id"], "signer resource ID"),
        trusted_time_source_id=_identifier(
            hardware["trusted_time_source_id"], "trusted time source ID"
        ),
        audit_sink_id=_identifier(hardware["audit_sink_id"], "audit sink ID"),
        audit_sink_key_id=_identifier(hardware["audit_sink_key_id"], "audit sink key ID"),
        audit_sink_public_key=audit_public_key,
        audit_endpoint_url=audit_endpoint_url,
        audit_network_cidr=audit_network_cidr,
        audit_tls_server_spki_sha256=_sha256(
            hardware["audit_tls_server_spki_sha256"],
            "audit TLS server SPKI",
        ),
        artifacts=tuple(artifacts),
        deployment_authority_key_id=pinned_key_id,
        deployment_authority_public_key=pinned_deployment_authority_public_key,
        issued_at_utc=issued,
    )


def verify_nano3_fixture_k230_monotonic_authority_package_envelope(
    *,
    record_bytes: bytes,
    signature: bytes,
    expected_profile: Nano3FixtureK230MonotonicAuthorityPackageProfile,
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> Nano3FixtureK230MonotonicAuthorityPackageEnvelope:
    expected_bytes = canonical_nano3_fixture_k230_monotonic_authority_package_profile_bytes(
        expected_profile,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    if type(record_bytes) is not bytes or record_bytes != expected_bytes:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package record differs from the exact profile"
        )
    try:
        parsed = json.loads(record_bytes.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicAuthorityPackageError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority package record is invalid JSON: {exc}"
        ) from exc
    if type(parsed) is not dict or _canonical(parsed) != record_bytes:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package record is not canonical JSON"
        )
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package signature must be exactly 64 immutable bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(expected_profile.deployment_authority_public_key).verify(
            signature, record_bytes
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package deployment signature is invalid"
        ) from exc
    return Nano3FixtureK230MonotonicAuthorityPackageEnvelope(
        record_bytes=record_bytes,
        signature=signature,
        profile=expected_profile,
    )


def _payload_tuple(
    profile: Nano3FixtureK230MonotonicAuthorityPackageProfile,
    payloads: Mapping[str, bytes],
    *,
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> Tuple[Tuple[str, bytes], ...]:
    if type(payloads) is not dict or tuple(payloads) != _ARTIFACT_PURPOSES:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package payloads must use the exact ordered purpose set"
        )
    result = []
    for artifact in profile.artifacts:
        payload = payloads[artifact.purpose]
        if (
            type(payload) is not bytes
            or len(payload) != artifact.size_bytes
            or hashlib.sha256(payload).hexdigest() != artifact.sha256
        ):
            raise Nano3FixtureK230MonotonicAuthorityPackageError(
                f"authority {artifact.purpose} payload differs from its manifest"
            )
        result.append((artifact.purpose, payload))
    exact = dict(result)
    authority = controller_deployment.profile.monotonic_authority
    try:
        hardware_backend_profile = parse_nano3_fixture_k230_monotonic_authority_backend_profile(
            profile_bytes=exact["hardware_adapter_config"],
            expected_authority_id=authority.authority_id,
            expected_journal_generation_id=(controller_deployment.profile.journal_generation_id),
            expected_authority_public_key=authority.authority_public_key,
        )
    except Nano3FixtureK230MonotonicAuthorityBackendProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority hardware backend failed closed: {exc}"
        ) from exc
    try:
        authority_image_profile = parse_nano3_fixture_k230_monotonic_authority_image_profile(
            profile_bytes=exact["image_profile"],
            expected_authority_id=authority.authority_id,
            expected_journal_generation_id=(controller_deployment.profile.journal_generation_id),
        )
    except Nano3FixtureK230MonotonicAuthorityImageProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority image profile failed closed: {exc}"
        ) from exc
    verify_nano3_fixture_k230_monotonic_authority_physical_qualification(
        exact["physical_qualification"],
        authority_image_profile=authority_image_profile,
    )
    if (
        hardware_backend_profile.counter_resource_id != profile.counter_resource_id
        or hardware_backend_profile.signer_resource_id != profile.signer_resource_id
        or hardware_backend_profile.trusted_time_source_id != profile.trusted_time_source_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority hardware backend resource identities differ from the manifest"
        )
    if (
        authority_image_profile.authority_firmware_sha256 != profile.authority_firmware_sha256
        or authority_image_profile.authority_image_sha256 != profile.authority_image_sha256
        or authority_image_profile.authority_boot_chain_sha256
        != profile.authority_boot_chain_sha256
        or authority_image_profile.journal_storage_identity_sha256
        != profile.journal_storage_identity_sha256
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority image profile identities differ from the manifest"
        )
    expected = build_nano3_fixture_k230_monotonic_authority_package_payloads(
        service_artifact=exact["service_artifact"],
        bootstrap_envelope_bytes=exact["bootstrap_profile"],
        ca_bundle=exact["ca_bundle"],
        server_certificate=exact["server_certificate"],
        audit_ca_bundle=exact["audit_ca_bundle"],
        audit_client_certificate=exact["audit_client_certificate"],
        hardware_adapter_artifact=exact["hardware_adapter_artifact"],
        hardware_backend_profile=hardware_backend_profile,
        authority_image_profile=authority_image_profile,
        physical_qualification_bytes=exact["physical_qualification"],
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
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
    if exact != expected:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority hardened unit or immutable configuration differs"
        )
    return tuple(result)


def _add_tar_member(archive: tarfile.TarFile, name: str, payload: bytes, mode: int) -> None:
    item = tarfile.TarInfo(name=name)
    item.size = len(payload)
    item.mode = mode
    item.uid = 0
    item.gid = 0
    item.uname = "root"
    item.gname = "root"
    item.mtime = 0
    item.type = tarfile.REGTYPE
    archive.addfile(item, io.BytesIO(payload))


def _canonical_package_bytes(
    envelope: Nano3FixtureK230MonotonicAuthorityPackageEnvelope,
    payloads: Tuple[Tuple[str, bytes], ...],
) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        _add_tar_member(archive, _MANIFEST_NAME, envelope.record_bytes, 0o444)
        _add_tar_member(archive, _SIGNATURE_NAME, envelope.signature, 0o444)
        for artifact, (purpose, payload) in zip(envelope.profile.artifacts, payloads):
            if artifact.purpose != purpose:
                raise Nano3FixtureK230MonotonicAuthorityPackageError(
                    "authority package payload order differs"
                )
            _add_tar_member(
                archive,
                _PAYLOAD_PREFIX + purpose,
                payload,
                artifact.mode,
            )
    package_bytes = output.getvalue()
    if len(package_bytes) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package archive exceeds its byte bound"
        )
    return package_bytes


def build_nano3_fixture_k230_monotonic_authority_package(
    *,
    envelope: Nano3FixtureK230MonotonicAuthorityPackageEnvelope,
    payloads: Mapping[str, bytes],
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> Nano3FixtureK230MonotonicAuthorityPackage:
    verified = verify_nano3_fixture_k230_monotonic_authority_package_envelope(
        record_bytes=envelope.record_bytes,
        signature=envelope.signature,
        expected_profile=envelope.profile,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    exact_payloads = _payload_tuple(
        verified.profile,
        payloads,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    package_bytes = _canonical_package_bytes(verified, exact_payloads)
    return Nano3FixtureK230MonotonicAuthorityPackage(
        envelope=verified,
        package_bytes=package_bytes,
        payloads=exact_payloads,
    )


def _member_payload(archive: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    handle = archive.extractfile(member)
    if handle is None:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package member has no payload"
        )
    payload = handle.read(member.size + 1)
    if len(payload) != member.size:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package member length differs"
        )
    return payload


def _verify_member(
    member: tarfile.TarInfo,
    *,
    expected_name: str,
    expected_mode: int,
    expected_size: int,
) -> None:
    if (
        member.name != expected_name
        or member.size != expected_size
        or not member.isreg()
        or member.type != tarfile.REGTYPE
        or member.mode != expected_mode
        or member.uid != 0
        or member.gid != 0
        or member.uname != "root"
        or member.gname != "root"
        or member.mtime != 0
        or member.linkname
        or member.pax_headers
        or member.devmajor != 0
        or member.devminor != 0
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority package member metadata differs: {expected_name}"
        )


def verify_nano3_fixture_k230_monotonic_authority_package(
    *,
    package_bytes: bytes,
    expected_profile: Nano3FixtureK230MonotonicAuthorityPackageProfile,
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> Nano3FixtureK230MonotonicAuthorityPackage:
    """Verify a canonical archive entirely in memory; never extract it."""

    if (
        type(package_bytes) is not bytes
        or not package_bytes
        or len(package_bytes) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package bytes are invalid or oversized"
        )
    expected_profile = validate_nano3_fixture_k230_monotonic_authority_package_profile(
        expected_profile,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    expected_names = (
        _MANIFEST_NAME,
        _SIGNATURE_NAME,
        *(_PAYLOAD_PREFIX + purpose for purpose in _ARTIFACT_PURPOSES),
    )
    expected_modes = (
        0o444,
        0o444,
        *(artifact.mode for artifact in expected_profile.artifacts),
    )
    expected_sizes = (
        len(_canonical(_profile_mapping(expected_profile))),
        64,
        *(artifact.size_bytes for artifact in expected_profile.artifacts),
    )
    try:
        with tarfile.open(fileobj=io.BytesIO(package_bytes), mode="r:") as archive:
            members = archive.getmembers()
            if tuple(item.name for item in members) != expected_names:
                raise Nano3FixtureK230MonotonicAuthorityPackageError(
                    "authority package member set or order differs"
                )
            values = []
            for member, name, mode, size in zip(
                members, expected_names, expected_modes, expected_sizes
            ):
                _verify_member(
                    member,
                    expected_name=name,
                    expected_mode=mode,
                    expected_size=size,
                )
                values.append(_member_payload(archive, member))
    except Nano3FixtureK230MonotonicAuthorityPackageError:
        raise
    except (OSError, EOFError, tarfile.TarError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority package archive is invalid: {exc}"
        ) from exc
    envelope = verify_nano3_fixture_k230_monotonic_authority_package_envelope(
        record_bytes=values[0],
        signature=values[1],
        expected_profile=expected_profile,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    payload_mapping = dict(zip(_ARTIFACT_PURPOSES, values[2:]))
    exact_payloads = _payload_tuple(
        envelope.profile,
        payload_mapping,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    canonical = _canonical_package_bytes(envelope, exact_payloads)
    if canonical != package_bytes:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package archive is not byte-exact canonical USTAR"
        )
    return Nano3FixtureK230MonotonicAuthorityPackage(
        envelope=envelope,
        package_bytes=package_bytes,
        payloads=exact_payloads,
    )


def load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
    *,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
) -> Nano3FixtureK230MonotonicAuthorityLoadedPackage:
    """Two-pass load using only package bytes and one external Ed25519 trust pin."""

    if (
        type(package_bytes) is not bytes
        or not package_bytes
        or len(package_bytes) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "authority package bytes are invalid or oversized"
        )
    if (
        type(pinned_deployment_authority_public_key) is not bytes
        or len(pinned_deployment_authority_public_key) != 32
    ):
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            "deployment authority trust pin must be exactly 32 immutable bytes"
        )
    try:
        with tarfile.open(fileobj=io.BytesIO(package_bytes), mode="r:") as archive:
            members = archive.getmembers()
            if len(members) < 2:
                raise Nano3FixtureK230MonotonicAuthorityPackageError(
                    "authority package lacks signed manifest members"
                )
            manifest_member, signature_member = members[:2]
            if (
                not 1
                <= manifest_member.size
                <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_MANIFEST_BYTES
            ):
                raise Nano3FixtureK230MonotonicAuthorityPackageError(
                    "authority package manifest member size is invalid"
                )
            _verify_member(
                manifest_member,
                expected_name=_MANIFEST_NAME,
                expected_mode=0o444,
                expected_size=manifest_member.size,
            )
            _verify_member(
                signature_member,
                expected_name=_SIGNATURE_NAME,
                expected_mode=0o444,
                expected_size=64,
            )
            record_bytes = _member_payload(archive, manifest_member)
            signature = _member_payload(archive, signature_member)
            try:
                Ed25519PublicKey.from_public_bytes(pinned_deployment_authority_public_key).verify(
                    signature, record_bytes
                )
            except (InvalidSignature, ValueError) as exc:
                raise Nano3FixtureK230MonotonicAuthorityPackageError(
                    "authority package signature is invalid for the external trust pin"
                ) from exc
            profile = _parse_signed_package_profile(
                record_bytes,
                pinned_deployment_authority_public_key=(pinned_deployment_authority_public_key),
            )
            expected_names = (
                _MANIFEST_NAME,
                _SIGNATURE_NAME,
                *(_PAYLOAD_PREFIX + purpose for purpose in _ARTIFACT_PURPOSES),
            )
            if tuple(member.name for member in members) != expected_names:
                raise Nano3FixtureK230MonotonicAuthorityPackageError(
                    "authority package member set or order differs"
                )
            bootstrap_bytes = None
            for member, artifact in zip(members[2:], profile.artifacts):
                _verify_member(
                    member,
                    expected_name=_PAYLOAD_PREFIX + artifact.purpose,
                    expected_mode=artifact.mode,
                    expected_size=artifact.size_bytes,
                )
                if artifact.purpose == "bootstrap_profile":
                    bootstrap_bytes = _member_payload(archive, member)
                    if hashlib.sha256(bootstrap_bytes).hexdigest() != artifact.sha256:
                        raise Nano3FixtureK230MonotonicAuthorityPackageError(
                            "authority bootstrap payload differs from signed manifest"
                        )
            if bootstrap_bytes is None:
                raise Nano3FixtureK230MonotonicAuthorityPackageError(
                    "authority package lacks its bootstrap payload"
                )
    except Nano3FixtureK230MonotonicAuthorityPackageError:
        raise
    except (OSError, EOFError, tarfile.TarError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority package archive is invalid: {exc}"
        ) from exc
    try:
        bootstrap = parse_nano3_fixture_k230_monotonic_authority_bootstrap_envelope(
            envelope_bytes=bootstrap_bytes,
            pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
            expected_package_deployment_id=profile.deployment_id,
            expected_package_deployment_revision=profile.deployment_revision,
        )
    except Nano3FixtureK230MonotonicAuthorityBootstrapError as exc:
        raise Nano3FixtureK230MonotonicAuthorityPackageError(
            f"authority package bootstrap failed closed: {exc}"
        ) from exc
    verified = verify_nano3_fixture_k230_monotonic_authority_package(
        package_bytes=package_bytes,
        expected_profile=profile,
        controller_deployment=bootstrap.controller_deployment,
        endpoint_profile=bootstrap.endpoint_profile,
        acquisition_profile=bootstrap.acquisition_profile,
    )
    return Nano3FixtureK230MonotonicAuthorityLoadedPackage(
        package=verified,
        bootstrap=bootstrap,
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_MANIFEST_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_ARTIFACT_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_CONFIG_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_POLICY_SCHEMA",
    "Nano3FixtureK230MonotonicAuthorityPackageError",
    "Nano3FixtureK230MonotonicAuthorityArtifact",
    "Nano3FixtureK230MonotonicAuthorityPackageProfile",
    "Nano3FixtureK230MonotonicAuthorityPackageEnvelope",
    "Nano3FixtureK230MonotonicAuthorityPackage",
    "Nano3FixtureK230MonotonicAuthorityLoadedPackage",
    "Nano3FixtureK230MonotonicAuthorityPackageSigner",
    "verify_nano3_fixture_k230_monotonic_authority_physical_qualification",
    "build_nano3_fixture_k230_monotonic_authority_package_payloads",
    "build_nano3_fixture_k230_monotonic_authority_artifacts",
    "validate_nano3_fixture_k230_monotonic_authority_package_profile",
    "canonical_nano3_fixture_k230_monotonic_authority_package_profile_bytes",
    "build_nano3_fixture_k230_monotonic_authority_package_envelope",
    "verify_nano3_fixture_k230_monotonic_authority_package_envelope",
    "build_nano3_fixture_k230_monotonic_authority_package",
    "verify_nano3_fixture_k230_monotonic_authority_package",
    "load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin",
]
