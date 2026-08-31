# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Production startup composition for the independent Nano 3 authority.

Preflight is deliberately non-contacting: it reverifies package-v7
credentials and installed artifacts, checks the exact immutable runtime
configuration, reopens both pre-provisioned crash journals, validates the
root-owned adapter launch identity, and builds both TLS contexts without
starting a child, contacting the audit sink, or binding a listener.

Activation starts the exact stdio hardware adapter and bootstraps UTC only from
fresh request-bound samples signed by its package-pinned authority key.  The
same serialized child then provides the counter/signing boundary.  Activation
creates the TLS 1.3 audit exchange, recovers audit/authority state, and obtains
the mandatory startup audit acknowledgement.  Listener binding is still an
explicit final operation owned by the returned runtime.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import threading
import time
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from http.server import HTTPServer
from pathlib import Path, PurePosixPath
from typing import Callable, Mapping

from cryptography import x509

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_protocol import (
    Nano3FixtureK230MonotonicAuthorityAdapterClient,
    Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    build_nano3_fixture_k230_monotonic_authority_remote_hardware,
    load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_stdio import (
    Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange,
    Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile,
    load_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile_from_package,
    validate_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_https import (
    Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_journal import (
    Nano3FixtureK230MonotonicAuthorityAuditJournal,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_protocol import (
    Nano3FixtureK230MonotonicAuthorityAuditProfile,
    load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_runtime import (
    Nano3FixtureK230MonotonicAuthorityAuditRuntime,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_credentials import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_DIRECTORY,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH,
    Nano3FixtureK230MonotonicAuthorityCredentials,
    load_nano3_fixture_k230_monotonic_authority_credentials,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_journal import (
    Nano3FixtureK230MonotonicAuthorityJournal,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_profile import (
    Nano3FixtureK230MonotonicAuthorityImageProfile,
    parse_nano3_fixture_k230_monotonic_authority_image_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_release import (
    Nano3FixtureK230MonotonicAuthorityImageQualification,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_CONFIG_SCHEMA,
    verify_nano3_fixture_k230_monotonic_authority_physical_qualification,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_service import (
    Nano3FixtureK230MonotonicAuthorityHttpsProfile,
    Nano3FixtureK230MonotonicAuthorityService,
    build_nano3_fixture_k230_monotonic_authority_https_server,
    build_nano3_fixture_k230_monotonic_authority_tls_context,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_time_protocol import (
    Nano3FixtureK230MonotonicAuthorityTimeProfile,
    Nano3FixtureK230MonotonicAuthorityTrustedUtcClock as SignedTrustedUtcClock,
    load_nano3_fixture_k230_monotonic_authority_time_profile_from_package,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_ROOT = (
    "/var/lib/dcent/nano3-k230-monotonic-authority"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_ROOT = (
    "/var/lib/dcent/nano3-k230-monotonic-authority-audit"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_LOCK_FILE = ".runtime.lock"

_MAX_CONFIG_BYTES = 512 * 1024
_MAX_CLOCK = 0x7FFF_FFFF_FFFF_FFFF
_CONFIG_PATH_PURPOSES = (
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

Nano3FixtureK230MonotonicAuthorityTrustedUtcClock = Callable[[], int]
Nano3FixtureK230MonotonicAuthorityRuntimeIdSource = Callable[[], str]
Nano3FixtureK230MonotonicAuthorityRuntimeAdapterFactory = Callable[
    [Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile],
    Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange,
]
Nano3FixtureK230MonotonicAuthorityRuntimeAuditFactory = Callable[
    [
        Nano3FixtureK230MonotonicAuthorityCredentials,
        Nano3FixtureK230MonotonicAuthorityTrustedUtcClock,
    ],
    Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange,
]
Nano3FixtureK230MonotonicAuthorityRuntimeTimeFactory = Callable[
    [Nano3FixtureK230MonotonicAuthorityTimeProfile, object],
    Nano3FixtureK230MonotonicAuthorityTrustedUtcClock,
]


class Nano3FixtureK230MonotonicAuthorityRuntimeError(RuntimeError):
    """Production preflight, activation, or lifecycle failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityRuntimePreflightPosture:
    external_trust_pin_verified: bool = field(default=True, init=False)
    installed_artifacts_verified: bool = field(default=True, init=False)
    immutable_runtime_config_verified: bool = field(default=True, init=False)
    authority_journal_reopened: bool = field(default=True, init=False)
    audit_journal_reopened: bool = field(default=True, init=False)
    authority_tls_context_built: bool = field(default=True, init=False)
    audit_tls_context_built: bool = field(default=True, init=False)
    signed_time_profile_verified: bool = field(default=True, init=False)
    image_profile_verified: bool = field(default=True, init=False)
    physical_qualification_verified: bool = field(default=True, init=False)
    hardware_process_started: bool = field(default=False, init=False)
    audit_sink_contacted: bool = field(default=False, init=False)
    listener_bound: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    durable_external_audit_proven: bool = field(default=False, init=False)
    trusted_time_source_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityRuntimePosture:
    hardware_process_started: bool
    startup_state_join_acknowledged: bool
    listener_bound: bool
    authority_journal_reopened: bool = field(default=True, init=False)
    audit_journal_reopened: bool = field(default=True, init=False)
    tls_1_3_mtls_required: bool = field(default=True, init=False)
    signed_time_samples_required: bool = field(default=True, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    durable_external_audit_proven: bool = field(default=False, init=False)
    trusted_time_source_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityRuntimePreflight:
    credentials: Nano3FixtureK230MonotonicAuthorityCredentials
    adapter_profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile
    adapter_stdio_profile: Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile
    time_profile: Nano3FixtureK230MonotonicAuthorityTimeProfile
    image_profile: Nano3FixtureK230MonotonicAuthorityImageProfile
    physical_qualification: Nano3FixtureK230MonotonicAuthorityImageQualification
    audit_profile: Nano3FixtureK230MonotonicAuthorityAuditProfile
    authority_journal_root: Path
    audit_journal_root: Path
    authority_journal: Nano3FixtureK230MonotonicAuthorityJournal
    audit_journal: Nano3FixtureK230MonotonicAuthorityAuditJournal
    https_profile: Nano3FixtureK230MonotonicAuthorityHttpsProfile
    posture: Nano3FixtureK230MonotonicAuthorityRuntimePreflightPosture = field(
        default_factory=Nano3FixtureK230MonotonicAuthorityRuntimePreflightPosture,
        init=False,
    )
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority immutable runtime config contains a duplicate key"
            )
        result[key] = value
    return result


def _canonical(value: object) -> bytes:
    try:
        return (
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
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority immutable runtime config cannot be canonicalized"
        ) from exc


def _load_canonical_config(raw: bytes) -> Mapping[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_CONFIG_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority immutable runtime config is invalid or oversized"
        )
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicAuthorityRuntimeError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority immutable runtime config is invalid JSON"
        ) from exc
    if type(value) is not dict or _canonical(value) != raw:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority immutable runtime config is not canonical ASCII JSON"
        )
    return value


def _map_root(root: Path, absolute: str) -> Path:
    pure = PurePosixPath(absolute)
    if not pure.is_absolute() or ".." in pure.parts:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority runtime path is not canonical absolute POSIX"
        )
    result = root.joinpath(*pure.parts[1:])
    cursor = result.parent
    while cursor != root:
        if cursor.is_symlink():
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority runtime path crosses a symlink"
            )
        cursor = cursor.parent
    return result


def _expected_runtime_config(
    credentials: Nano3FixtureK230MonotonicAuthorityCredentials,
) -> Mapping[str, object]:
    package = credentials.loaded_package.package
    profile = package.envelope.profile
    bootstrap = credentials.loaded_package.bootstrap
    authority = bootstrap.controller_deployment.profile.monotonic_authority
    artifact_paths = {item.purpose: item.install_path for item in profile.artifacts}
    return {
        "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_CONFIG_SCHEMA,
        "controller_deployment_profile_sha256": hashlib.sha256(
            bootstrap.controller_deployment.record_bytes
        ).hexdigest(),
        "authority_id": authority.authority_id,
        "journal_generation_id": bootstrap.controller_deployment.profile.journal_generation_id,
        "endpoint_url": authority.endpoint_url,
        "listen_ip": profile.listen_ip,
        "controller_network_cidr": profile.controller_network_cidr,
        "service_account": profile.service_account,
        "journal_root": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_ROOT,
        "audit_journal_root": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_ROOT,
        "package_archive_path": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH,
        "paths": {purpose: artifact_paths[purpose] for purpose in _CONFIG_PATH_PURPOSES},
        "credential_names": dict(NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_NAMES),
        "credential_directory": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CREDENTIAL_DIRECTORY,
        "hardware": {
            "counter_resource_id": profile.counter_resource_id,
            "signer_resource_id": profile.signer_resource_id,
        },
        "trusted_time_source_id": profile.trusted_time_source_id,
        "audit_sink_id": profile.audit_sink_id,
        "audit_sink_key_id": profile.audit_sink_key_id,
        "audit_sink_public_key_hex": profile.audit_sink_public_key.hex(),
        "audit_endpoint_url": profile.audit_endpoint_url,
        "audit_network_cidr": profile.audit_network_cidr,
        "audit_tls_server_spki_sha256": profile.audit_tls_server_spki_sha256,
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


def _clock(clock: Nano3FixtureK230MonotonicAuthorityTrustedUtcClock) -> int:
    if not callable(clock):
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority trusted UTC clock is required"
        )
    try:
        value = clock()
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority trusted UTC clock failed"
        ) from exc
    if type(value) is not int or not 1 <= value <= _MAX_CLOCK:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority trusted UTC clock returned an invalid value"
        )
    return value


def _live_certificate(raw: bytes, *, now: int, context: str) -> None:
    try:
        certificate = x509.load_pem_x509_certificate(raw)
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(f"{context} cannot be parsed") from exc
    instant = datetime.fromtimestamp(now, tz=timezone.utc)
    if not certificate.not_valid_before_utc <= instant < certificate.not_valid_after_utc:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            f"{context} is not valid at trusted startup time"
        )


class _RuntimeProcessLock:
    def __init__(self, *, root: Path, generation_id: str):
        path = root / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_LOCK_FILE
        if path.is_symlink():
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority runtime lock must not be a symlink"
            )
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags, 0o600)
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority runtime lock cannot be opened"
            ) from exc
        self._descriptor = descriptor
        self._closed = False
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                    "authority runtime lock metadata is invalid"
                )
            if os.name != "nt" and stat.S_IMODE(metadata.st_mode) != 0o600:
                raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                    "authority runtime lock mode differs"
                )
            new_identity = metadata.st_size == 0
            if new_identity and os.name == "nt":
                os.write(descriptor, b"\x00")
                os.fsync(descriptor)
            self._acquire()
            expected = (
                f"dcent.nano3.fixture-k230-monotonic-authority-runtime-lock.v1\n{generation_id}\n"
            ).encode("ascii")
            metadata = os.fstat(descriptor)
            if new_identity:
                os.ftruncate(descriptor, 0)
                os.lseek(descriptor, 0, os.SEEK_SET)
                offset = 0
                while offset < len(expected):
                    written = os.write(descriptor, expected[offset:])
                    if written <= 0:
                        raise OSError("runtime lock identity write made no progress")
                    offset += written
                os.fsync(descriptor)
            else:
                if metadata.st_size != len(expected):
                    raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                        "authority runtime lock identity length differs"
                    )
                os.lseek(descriptor, 0, os.SEEK_SET)
                actual = os.read(descriptor, len(expected) + 1)
                if actual != expected:
                    raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                        "authority runtime lock identity differs"
                    )
        except BaseException:
            self.close()
            raise

    def _acquire(self) -> None:
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(self._descriptor, 0, os.SEEK_SET)
                msvcrt.locking(self._descriptor, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority runtime journal is already exclusively active"
            ) from exc

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(self._descriptor, 0, os.SEEK_SET)
                msvcrt.locking(self._descriptor, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._descriptor, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(self._descriptor)


def preflight_nano3_fixture_k230_monotonic_authority_runtime(
    *,
    filesystem_root: Path,
) -> Nano3FixtureK230MonotonicAuthorityRuntimePreflight:
    """Verify all local production inputs without child/network/listener contact."""

    try:
        loaded_credentials = load_nano3_fixture_k230_monotonic_authority_credentials(
            filesystem_root=filesystem_root
        )
        package = loaded_credentials.loaded_package.package
        package_profile = package.envelope.profile
        payloads = dict(package.payloads)
        installed_paths = dict(loaded_credentials.installed_artifact_paths)
        runtime_config = _load_canonical_config(payloads["immutable_config"])
        if runtime_config != _expected_runtime_config(loaded_credentials):
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority immutable runtime config differs from signed package identities"
            )
        image_profile = parse_nano3_fixture_k230_monotonic_authority_image_profile(
            profile_bytes=payloads["image_profile"],
            expected_authority_id=package_profile.authority_id,
            expected_journal_generation_id=package_profile.journal_generation_id,
        )
        physical_qualification = (
            verify_nano3_fixture_k230_monotonic_authority_physical_qualification(
                payloads["physical_qualification"],
                authority_image_profile=image_profile,
            )
        )
        adapter_profile = load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=(
                package_profile.deployment_authority_public_key
            ),
        )
        base_stdio_profile = (
            load_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile_from_package(
                package_bytes=package.package_bytes,
                pinned_deployment_authority_public_key=(
                    package_profile.deployment_authority_public_key
                ),
            )
        )
        time_profile = load_nano3_fixture_k230_monotonic_authority_time_profile_from_package(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=(
                package_profile.deployment_authority_public_key
            ),
        )
        executable = installed_paths["hardware_adapter_artifact"]
        config = installed_paths["hardware_adapter_config"]
        owner_uid = 0 if filesystem_root == Path("/") else executable.stat().st_uid
        owner_gid = 0 if filesystem_root == Path("/") else executable.stat().st_gid
        stdio_profile = validate_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile(
            replace(
                base_stdio_profile,
                executable_path=executable,
                config_path=config,
                owner_uid=owner_uid,
                owner_gid=owner_gid,
            )
        )
        audit_profile = load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=(
                package_profile.deployment_authority_public_key
            ),
        )
        authority_root = _map_root(
            filesystem_root,
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_ROOT,
        )
        audit_root = _map_root(
            filesystem_root,
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_ROOT,
        )
        bootstrap = loaded_credentials.loaded_package.bootstrap
        authority_journal = Nano3FixtureK230MonotonicAuthorityJournal(
            authority_root,
            deployment=bootstrap.controller_deployment,
        )
        audit_journal = Nano3FixtureK230MonotonicAuthorityAuditJournal(
            root=audit_root,
            profile=audit_profile,
        )
        https_profile = Nano3FixtureK230MonotonicAuthorityHttpsProfile(
            deployment=bootstrap.controller_deployment,
            endpoint_profile=bootstrap.endpoint_profile,
            acquisition_profile=bootstrap.acquisition_profile,
            listen_ip=package_profile.listen_ip,
            ca_bundle_path=loaded_credentials.ca_bundle_path,
            server_certificate_path=loaded_credentials.server_certificate_path,
            server_private_key_path=loaded_credentials.server_private_key_path,
        )
        build_nano3_fixture_k230_monotonic_authority_tls_context(https_profile)
        Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
            credentials=loaded_credentials,
            _utc_clock=lambda: package_profile.issued_at_utc,
        )
    except Nano3FixtureK230MonotonicAuthorityRuntimeError:
        raise
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority production preflight failed closed"
        ) from exc
    return Nano3FixtureK230MonotonicAuthorityRuntimePreflight(
        credentials=loaded_credentials,
        adapter_profile=adapter_profile,
        adapter_stdio_profile=stdio_profile,
        time_profile=time_profile,
        image_profile=image_profile,
        physical_qualification=physical_qualification,
        audit_profile=audit_profile,
        authority_journal_root=authority_root,
        audit_journal_root=audit_root,
        authority_journal=authority_journal,
        audit_journal=audit_journal,
        https_profile=https_profile,
    )


def _default_adapter_factory(
    profile: Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile,
) -> Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange:
    return Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange(profile)


def _default_audit_factory(
    credentials: Nano3FixtureK230MonotonicAuthorityCredentials,
    clock: Nano3FixtureK230MonotonicAuthorityTrustedUtcClock,
) -> Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange:
    return Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=credentials,
        _utc_clock=clock,
    )


def _default_time_factory(
    profile: Nano3FixtureK230MonotonicAuthorityTimeProfile,
    exchange: object,
) -> Nano3FixtureK230MonotonicAuthorityTrustedUtcClock:
    if not callable(exchange):
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority signed-time exchange is not callable"
        )
    return SignedTrustedUtcClock(
        profile=profile,
        exchange=exchange,
        request_id=lambda: str(uuid.uuid4()),
        challenge=lambda: secrets.token_bytes(32),
        monotonic_ns=time.monotonic_ns,
    )


class Nano3FixtureK230MonotonicAuthorityRuntime:
    """Activated process graph; binding and shutdown remain explicit."""

    def __init__(
        self,
        *,
        preflight: Nano3FixtureK230MonotonicAuthorityRuntimePreflight,
        adapter_exchange: object,
        adapter_client: Nano3FixtureK230MonotonicAuthorityAdapterClient,
        audit_exchange: object,
        audit_runtime: Nano3FixtureK230MonotonicAuthorityAuditRuntime,
        service: Nano3FixtureK230MonotonicAuthorityService,
        process_lock: _RuntimeProcessLock,
    ):
        self.preflight = preflight
        self.adapter_exchange = adapter_exchange
        self.adapter_client = adapter_client
        self.audit_exchange = audit_exchange
        self.audit_runtime = audit_runtime
        self.service = service
        self._process_lock = process_lock
        self._server: HTTPServer | None = None
        self._closed = False
        self._lock = threading.Lock()

    @property
    def posture(self) -> Nano3FixtureK230MonotonicAuthorityRuntimePosture:
        process_started = not self._closed
        adapter_posture = getattr(self.adapter_exchange, "posture", None)
        if adapter_posture is not None:
            process_started = bool(getattr(adapter_posture, "process_started", False))
        return Nano3FixtureK230MonotonicAuthorityRuntimePosture(
            hardware_process_started=process_started,
            startup_state_join_acknowledged=not self._closed,
            listener_bound=self._server is not None,
        )

    def bind(self) -> HTTPServer:
        """Bind once after all recovery and startup audit gates have succeeded."""

        try:
            with self._lock:
                if self._closed or self._server is not None:
                    raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                        "authority runtime cannot bind in its current state"
                    )
                server = build_nano3_fixture_k230_monotonic_authority_https_server(
                    profile=self.preflight.https_profile,
                    service=self.service,
                )
                self._server = server
                return server
        except Nano3FixtureK230MonotonicAuthorityRuntimeError:
            raise
        except Exception as exc:
            try:
                self.close()
            except Nano3FixtureK230MonotonicAuthorityRuntimeError:
                pass
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority HTTPS listener bind failed closed"
            ) from exc

    def serve_forever(self) -> None:
        try:
            server = self.bind()
            server.serve_forever(poll_interval=0.5)
        finally:
            self.close()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            server = self._server
            self._server = None
        error: Exception | None = None
        try:
            self.service.audit_shutdown()
        except Exception as exc:
            error = exc
        finally:
            if server is not None:
                server.server_close()
            close = getattr(self.adapter_exchange, "close", None)
            if callable(close):
                try:
                    close()
                except Exception as exc:
                    if error is None:
                        error = exc
            self._process_lock.close()
        if error is not None:
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority runtime shutdown failed closed"
            ) from error

    def __enter__(self) -> Nano3FixtureK230MonotonicAuthorityRuntime:
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        self.close()


def activate_nano3_fixture_k230_monotonic_authority_runtime(
    *,
    preflight: Nano3FixtureK230MonotonicAuthorityRuntimePreflight,
    adapter_request_id: Nano3FixtureK230MonotonicAuthorityRuntimeIdSource,
    audit_event_id: Nano3FixtureK230MonotonicAuthorityRuntimeIdSource,
    _adapter_factory: Nano3FixtureK230MonotonicAuthorityRuntimeAdapterFactory = (
        _default_adapter_factory
    ),
    _audit_factory: Nano3FixtureK230MonotonicAuthorityRuntimeAuditFactory = (
        _default_audit_factory
    ),
    _time_factory: Nano3FixtureK230MonotonicAuthorityRuntimeTimeFactory = (
        _default_time_factory
    ),
) -> Nano3FixtureK230MonotonicAuthorityRuntime:
    """Start the exact child and pass every recovery/audit gate before bind."""

    if type(preflight) is not Nano3FixtureK230MonotonicAuthorityRuntimePreflight:
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "exact authority runtime preflight is required"
        )
    if not all(
        callable(item)
        for item in (
            adapter_request_id,
            audit_event_id,
            _adapter_factory,
            _audit_factory,
            _time_factory,
        )
    ):
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority runtime activation dependencies are incomplete"
        )
    package = preflight.credentials.loaded_package.package
    package_profile = package.envelope.profile
    adapter_exchange: object | None = None
    process_lock: _RuntimeProcessLock | None = None
    try:
        process_lock = _RuntimeProcessLock(
            root=preflight.authority_journal_root,
            generation_id=(
                preflight.credentials.loaded_package.bootstrap.controller_deployment.profile.journal_generation_id
            ),
        )
        adapter_exchange = _adapter_factory(preflight.adapter_stdio_profile)
        if not callable(adapter_exchange):
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority adapter factory returned a non-callable exchange"
            )
        trusted_utc_clock = _time_factory(preflight.time_profile, adapter_exchange)
        now = _clock(trusted_utc_clock)
        if now < package_profile.issued_at_utc:
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority trusted startup time predates the signed package"
            )
        payloads = dict(package.payloads)
        _live_certificate(
            payloads["server_certificate"],
            now=now,
            context="authority certificate",
        )
        _live_certificate(
            payloads["audit_client_certificate"],
            now=now,
            context="authority audit-client certificate",
        )
    except Exception as exc:
        if adapter_exchange is not None:
            close = getattr(adapter_exchange, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
        if process_lock is not None:
            process_lock.close()
        if isinstance(exc, Nano3FixtureK230MonotonicAuthorityRuntimeError):
            raise
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority signed-time activation failed closed before listener bind"
        ) from exc
    try:
        adapter_client = Nano3FixtureK230MonotonicAuthorityAdapterClient(
            profile=preflight.adapter_profile,
            exchange=adapter_exchange,
            clock=trusted_utc_clock,
            request_id=adapter_request_id,
        )
        hardware = build_nano3_fixture_k230_monotonic_authority_remote_hardware(adapter_client)
        audit_exchange = _audit_factory(preflight.credentials, trusted_utc_clock)
        if not callable(audit_exchange):
            raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
                "authority audit factory returned a non-callable exchange"
            )
        audit_runtime = Nano3FixtureK230MonotonicAuthorityAuditRuntime(
            journal=preflight.audit_journal,
            authority_signer=hardware.sign,
            exchange=audit_exchange,
            clock=trusted_utc_clock,
            event_id=audit_event_id,
        )
        service = Nano3FixtureK230MonotonicAuthorityService(
            profile=preflight.https_profile,
            journal=preflight.authority_journal,
            hardware=hardware,
            audit=audit_runtime,
            clock=trusted_utc_clock,
        )
    except Exception as exc:
        if adapter_exchange is not None:
            close = getattr(adapter_exchange, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
        if process_lock is not None:
            process_lock.close()
        raise Nano3FixtureK230MonotonicAuthorityRuntimeError(
            "authority production activation failed closed before listener bind"
        ) from exc
    return Nano3FixtureK230MonotonicAuthorityRuntime(
        preflight=preflight,
        adapter_exchange=adapter_exchange,
        adapter_client=adapter_client,
        audit_exchange=audit_exchange,
        audit_runtime=audit_runtime,
        service=service,
        process_lock=process_lock,
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_ROOT",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_ROOT",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_LOCK_FILE",
    "Nano3FixtureK230MonotonicAuthorityTrustedUtcClock",
    "Nano3FixtureK230MonotonicAuthorityRuntimeIdSource",
    "Nano3FixtureK230MonotonicAuthorityRuntimeTimeFactory",
    "Nano3FixtureK230MonotonicAuthorityRuntimeError",
    "Nano3FixtureK230MonotonicAuthorityRuntimePreflightPosture",
    "Nano3FixtureK230MonotonicAuthorityRuntimePosture",
    "Nano3FixtureK230MonotonicAuthorityRuntimePreflight",
    "Nano3FixtureK230MonotonicAuthorityRuntime",
    "preflight_nano3_fixture_k230_monotonic_authority_runtime",
    "activate_nano3_fixture_k230_monotonic_authority_runtime",
]
