# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Production YubiHSM 2, TPM2 NV-counter, and linuxptp provider.

The provider performs live identity checks before serving any request.  It uses
the YubiHSM connector only as an untrusted transport for an authenticated,
encrypted asymmetric-auth session; executes byte-pinned TPM2 and linuxptp tools
without a shell; reads UTC from the pinned PHC; and never consults the host wall
clock.  Construction performs hardware contact and is therefore reserved for
the separately deployed authority machine, never the Nano miner.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.metadata
import json
import os
import re
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_protocol import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_SIGNING_PAYLOAD_BYTES,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_backend_profile import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AUTH_CREDENTIAL,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_AUTH_CREDENTIAL,
    Nano3FixtureK230MonotonicAuthorityBackendProfile,
    validate_nano3_fixture_k230_monotonic_authority_backend_profile,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_MAX_SIGNING_BYTES = (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_SIGNING_PAYLOAD_BYTES
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_COMMAND_TIMEOUT_SECONDS = 5
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_MAX_COMMAND_OUTPUT_BYTES = 128 * 1024

_MAX_COUNTER = 0x7FFF_FFFF_FFFF_FFFF
_PTP_SYSFS_ROOT = "/sys/class/ptp/ptp0"
_CREDENTIAL_DIRECTORY = "/run/credentials/dcent-nano3-k230-monotonic-authority.service"
_ENVIRONMENT = {
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/usr/sbin",
    "TZ": "UTC",
}


class Nano3FixtureK230MonotonicAuthorityProviderError(RuntimeError):
    """The selected live hardware provider failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityCommandResult:
    returncode: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityPtpSample:
    observed_at_utc: int
    uncertainty_ms: int
    master_offset_ns: int
    query_round_trip_ns: int
    current_utc_offset: int


Nano3FixtureK230MonotonicAuthorityCommandRunner = Callable[
    [Tuple[str, ...], int], Nano3FixtureK230MonotonicAuthorityCommandResult
]
Nano3FixtureK230MonotonicAuthorityByteReader = Callable[[str, int], bytes]
Nano3FixtureK230MonotonicAuthorityDeviceChecker = Callable[[str], None]
Nano3FixtureK230MonotonicAuthorityPtpIdentityReader = Callable[[], bytes]
Nano3FixtureK230MonotonicAuthorityPhcReader = Callable[[str], int]
Nano3FixtureK230MonotonicAuthorityHsmOpener = Callable[
    [Nano3FixtureK230MonotonicAuthorityBackendProfile, bytes], object
]


def _read_regular(path: str, maximum: int) -> bytes:
    if type(path) is not str or not path.startswith("/") or not maximum > 0:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "authority hardware file request is invalid"
        )
    target = Path(path)
    if target.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            f"authority hardware file must not be a symlink: {path}"
        )
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(target, flags)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            f"authority hardware file cannot be opened: {path}"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or not 0 < metadata.st_size <= maximum
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                f"authority hardware file metadata differs: {path}"
            )
        chunks: list[bytes] = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise Nano3FixtureK230MonotonicAuthorityProviderError(
                    f"authority hardware file is truncated: {path}"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                f"authority hardware file changed while reading: {path}"
            )
        return b"".join(chunks)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            f"authority hardware file cannot be read: {path}"
        ) from exc
    finally:
        os.close(descriptor)


def _check_character_device(path: str) -> None:
    target = Path(path)
    if target.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            f"authority device must not be a symlink: {path}"
        )
    try:
        metadata = os.stat(target, follow_symlinks=False)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            f"authority device cannot be inspected: {path}"
        ) from exc
    if not stat.S_ISCHR(metadata.st_mode):
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            f"authority resource is not a character device: {path}"
        )


def _run_command(
    arguments: Tuple[str, ...], timeout_seconds: int
) -> Nano3FixtureK230MonotonicAuthorityCommandResult:
    if (
        type(arguments) is not tuple
        or not arguments
        or any(type(item) is not str or not item for item in arguments)
        or type(timeout_seconds) is not int
        or not 1 <= timeout_seconds <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_COMMAND_TIMEOUT_SECONDS
    ):
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "authority hardware command vector is invalid"
        )
    try:
        result = subprocess.run(
            list(arguments),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            cwd="/",
            env=dict(_ENVIRONMENT),
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "authority hardware command could not execute"
        ) from exc
    if (
        type(result.stdout) is not bytes
        or type(result.stderr) is not bytes
        or len(result.stdout) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_MAX_COMMAND_OUTPUT_BYTES
        or len(result.stderr) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_MAX_COMMAND_OUTPUT_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "authority hardware command output is invalid or oversized"
        )
    return Nano3FixtureK230MonotonicAuthorityCommandResult(
        returncode=result.returncode,
        stdout=result.stdout,
        stderr=result.stderr,
    )


def nano3_fixture_k230_monotonic_authority_ptp_sysfs_identity_bytes() -> bytes:
    """Read the canonical PHC kernel identity used during package provisioning."""

    try:
        clock_name = Path(f"{_PTP_SYSFS_ROOT}/clock_name").read_text(encoding="ascii").strip()
        dev = Path(f"{_PTP_SYSFS_ROOT}/dev").read_text(encoding="ascii").strip()
        device_realpath = os.path.realpath(f"{_PTP_SYSFS_ROOT}/device")
    except (OSError, UnicodeError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "PTP sysfs identity cannot be read"
        ) from exc
    if (
        not clock_name
        or not clock_name.isascii()
        or not re.fullmatch(r"[0-9]+:[0-9]+", dev)
        or not device_realpath.startswith("/sys/devices/")
        or not os.path.isdir(device_realpath)
    ):
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "PTP sysfs identity is incomplete or noncanonical"
        )
    return (
        json.dumps(
            {
                "clock_name": clock_name,
                "device_realpath": device_realpath,
                "major_minor": dev,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _read_phc_nanoseconds(path: str) -> int:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "PTP PHC cannot be opened"
        ) from exc
    try:
        if not stat.S_ISCHR(os.fstat(descriptor).st_mode):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP PHC descriptor is not a character device"
            )
        dynamic_clock_id = (~descriptor << 3) | 3
        value = time.clock_gettime_ns(dynamic_clock_id)
    except (OSError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "PTP PHC cannot be read"
        ) from exc
    finally:
        os.close(descriptor)
    if type(value) is not int or value <= 0:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "PTP PHC returned an invalid timestamp"
        )
    return value


def _p256_private_key(raw: bytes) -> ec.EllipticCurvePrivateKey:
    try:
        key = serialization.load_pem_private_key(raw, password=None)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "YubiHSM asymmetric-auth credential cannot be parsed"
        ) from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "YubiHSM asymmetric-auth credential must be P-256"
        )
    return key


class _RealYubiHsmHandle:
    def __init__(self, *, hsm: object, session: object, key: object):
        self._hsm = hsm
        self._session = session
        self._key = key
        self._closed = False

    def sign(self, payload: bytes) -> bytes:
        if self._closed:
            raise Nano3FixtureK230MonotonicAuthorityProviderError("YubiHSM session is closed")
        try:
            result = self._key.sign_eddsa(payload)
        except Exception as exc:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "YubiHSM Ed25519 signing failed"
            ) from exc
        if type(result) is not bytes or len(result) != 64:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "YubiHSM Ed25519 signature length differs"
            )
        return result

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for value in (self._session, self._hsm):
            try:
                value.close()
            except Exception:
                pass


def _open_real_yubihsm(
    profile: Nano3FixtureK230MonotonicAuthorityBackendProfile,
    private_key_bytes: bytes,
    *,
    module_importer: Callable[[str], object] = importlib.import_module,
    distribution_version: Callable[[str], str] = importlib.metadata.version,
) -> _RealYubiHsmHandle:
    """Open and attest one exact HSM object using the official Python API."""

    try:
        if distribution_version("yubihsm") != profile.yubihsm_python_package_version:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "installed YubiHSM Python package version differs"
            )
        yubihsm = module_importer("yubihsm")
        objects = module_importer("yubihsm.objects")
        definitions = module_importer("yubihsm.defs")
    except Nano3FixtureK230MonotonicAuthorityProviderError:
        raise
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "official YubiHSM Python provider is unavailable"
        ) from exc
    private_key = _p256_private_key(private_key_bytes)
    hsm = None
    session = None
    try:
        hsm = yubihsm.YubiHsm.connect(profile.yubihsm_connector_url)
        device_info = hsm.get_device_info()
        if (
            device_info.serial != profile.yubihsm_serial
            or tuple(device_info.version) != profile.yubihsm_firmware_version
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "YubiHSM serial or firmware version differs"
            )
        device_public_key = hsm.get_device_public_key()
        device_spki = device_public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if (
            hashlib.sha256(device_spki).hexdigest()
            != profile.yubihsm_device_public_key_spki_sha256
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "YubiHSM device public key differs"
            )
        session = hsm.create_session_asymmetric(
            profile.yubihsm_authentication_key_id,
            private_key,
            device_public_key,
        )
        key = objects.AsymmetricKey(
            session,
            profile.yubihsm_signing_key_id,
            profile.yubihsm_signing_key_sequence,
        )
        info = key.get_info()
        label = info.label.decode("ascii") if type(info.label) is bytes else info.label
        if (
            info.id != profile.yubihsm_signing_key_id
            or info.sequence != profile.yubihsm_signing_key_sequence
            or label != profile.yubihsm_signing_key_label
            or info.domains != profile.yubihsm_signing_key_domains
            or info.object_type != definitions.OBJECT.ASYMMETRIC_KEY
            or info.algorithm != definitions.ALGORITHM.EC_ED25519
            or info.capabilities != definitions.CAPABILITY.SIGN_EDDSA
            or info.origin != definitions.ORIGIN.GENERATED
            or info.delegated_capabilities != definitions.CAPABILITY.NONE
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "YubiHSM signing object metadata differs"
            )
        public = key.get_public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        if public != profile.authority_public_key:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "YubiHSM signing object public key differs"
            )
        return _RealYubiHsmHandle(hsm=hsm, session=session, key=key)
    except Nano3FixtureK230MonotonicAuthorityProviderError:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
        if hsm is not None:
            try:
                hsm.close()
            except Exception:
                pass
        raise
    except Exception as exc:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
        if hsm is not None:
            try:
                hsm.close()
            except Exception:
                pass
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "YubiHSM live identity verification failed"
        ) from exc


def _yaml_property(raw: bytes, name: str) -> int:
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            "TPM fixed-properties output is not ASCII"
        ) from exc
    marker = f"{name}:"
    matches = [index for index, line in enumerate(lines) if line == marker]
    if len(matches) != 1:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            f"TPM fixed property is missing or duplicated: {name}"
        )
    for line in lines[matches[0] + 1 :]:
        if line and not line.startswith(" "):
            break
        match = re.fullmatch(r"\s+raw:\s+(0x[0-9A-Fa-f]{1,16})", line)
        if match is not None:
            return int(match.group(1), 16)
    raise Nano3FixtureK230MonotonicAuthorityProviderError(
        f"TPM fixed property lacks its raw value: {name}"
    )


def _single_field(raw: str, pattern: str, context: str) -> str:
    matches = re.findall(pattern, raw, flags=re.MULTILINE)
    if len(matches) != 1:
        raise Nano3FixtureK230MonotonicAuthorityProviderError(
            f"{context} is missing or duplicated"
        )
    return matches[0]


class Nano3FixtureK230MonotonicAuthorityYubiHsmTpm2Ptp:
    """One live fail-closed provider for all adapter callbacks."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureK230MonotonicAuthorityBackendProfile,
        yubihsm_auth_private_key_path: Path,
        tpm2_nv_auth_value_path: Path,
        _byte_reader: Nano3FixtureK230MonotonicAuthorityByteReader = _read_regular,
        _device_checker: Nano3FixtureK230MonotonicAuthorityDeviceChecker = (
            _check_character_device
        ),
        _command_runner: Nano3FixtureK230MonotonicAuthorityCommandRunner = _run_command,
        _ptp_identity_reader: Nano3FixtureK230MonotonicAuthorityPtpIdentityReader = (
            nano3_fixture_k230_monotonic_authority_ptp_sysfs_identity_bytes
        ),
        _phc_reader: Nano3FixtureK230MonotonicAuthorityPhcReader = _read_phc_nanoseconds,
        _hsm_opener: Nano3FixtureK230MonotonicAuthorityHsmOpener = _open_real_yubihsm,
        _monotonic_ns: Callable[[], int] = time.monotonic_ns,
    ):
        self.profile = validate_nano3_fixture_k230_monotonic_authority_backend_profile(profile)
        expected_yubi = Path(
            f"{_CREDENTIAL_DIRECTORY}/"
            f"{NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_AUTH_CREDENTIAL}"
        )
        expected_tpm = Path(
            f"{_CREDENTIAL_DIRECTORY}/"
            f"{NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TPM2_AUTH_CREDENTIAL}"
        )
        if (
            yubihsm_auth_private_key_path != expected_yubi
            or tpm2_nv_auth_value_path != expected_tpm
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "authority hardware credential paths differ from systemd delivery"
            )
        self._runner = _command_runner
        self._phc_reader = _phc_reader
        self._monotonic_ns = _monotonic_ns
        self._lock = threading.Lock()
        self._closed = False
        self._last_ptp_sample: Nano3FixtureK230MonotonicAuthorityPtpSample | None = None
        self._tpm_auth_path = str(tpm2_nv_auth_value_path)
        yubi_private = _byte_reader(str(yubihsm_auth_private_key_path), 16 * 1024)
        tpm_auth = _byte_reader(str(tpm2_nv_auth_value_path), 32)
        if len(tpm_auth) != 32 or (
            hashlib.sha256(tpm_auth).hexdigest() != self.profile.tpm2_nv_auth_value_sha256
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM2 NV auth credential differs"
            )
        yubi_key = _p256_private_key(yubi_private)
        yubi_spki = yubi_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if (
            hashlib.sha256(yubi_spki).hexdigest()
            != self.profile.yubihsm_auth_private_key_spki_sha256
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "YubiHSM asymmetric-auth credential differs"
            )
        for path, digest in self._tool_identities():
            raw = _byte_reader(path, 32 * 1024 * 1024)
            if hashlib.sha256(raw).hexdigest() != digest:
                raise Nano3FixtureK230MonotonicAuthorityProviderError(
                    f"authority hardware tool identity differs: {path}"
                )
        _device_checker(self.profile.tpm2_device_path)
        _device_checker(self.profile.ptp_device_path)
        ptp_identity = _ptp_identity_reader()
        if (
            type(ptp_identity) is not bytes
            or hashlib.sha256(ptp_identity).hexdigest()
            != self.profile.ptp_sysfs_identity_sha256
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP kernel device identity differs"
            )
        try:
            identity_mapping = json.loads(ptp_identity.decode("ascii"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP kernel identity is invalid"
            ) from exc
        if (
            type(identity_mapping) is not dict
            or identity_mapping.get("clock_name") != self.profile.ptp_clock_name
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP clock name differs"
            )
        self._verify_tpm_identity()
        self._hsm = _hsm_opener(self.profile, yubi_private)
        try:
            self._last_ptp_sample = self._read_ptp_sample_unlocked()
            self._read_counter_unlocked()
        except BaseException:
            self.close()
            raise

    def _tool_identities(self) -> tuple[tuple[str, str], ...]:
        return (
            (self.profile.tpm2_getcap_path, self.profile.tpm2_getcap_sha256),
            (
                self.profile.tpm2_nvreadpublic_path,
                self.profile.tpm2_nvreadpublic_sha256,
            ),
            (self.profile.tpm2_nvread_path, self.profile.tpm2_nvread_sha256),
            (
                self.profile.tpm2_nvincrement_path,
                self.profile.tpm2_nvincrement_sha256,
            ),
            (self.profile.pmc_path, self.profile.pmc_sha256),
        )

    def _checked_command(self, arguments: Tuple[str, ...]) -> bytes:
        try:
            result = self._runner(
                arguments,
                NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_COMMAND_TIMEOUT_SECONDS,
            )
        except Nano3FixtureK230MonotonicAuthorityProviderError:
            raise
        except Exception as exc:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "authority hardware command runner failed"
            ) from exc
        if (
            type(result) is not Nano3FixtureK230MonotonicAuthorityCommandResult
            or result.returncode != 0
            or result.stderr != b""
            or len(result.stdout)
            > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_MAX_COMMAND_OUTPUT_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "authority hardware command failed or emitted diagnostics"
            )
        return result.stdout

    def _verify_tpm_identity(self) -> None:
        fixed = self._checked_command(
            (
                self.profile.tpm2_getcap_path,
                "--tcti",
                self.profile.tpm2_tcti,
                "properties-fixed",
            )
        )
        if hashlib.sha256(fixed).hexdigest() != self.profile.tpm2_properties_fixed_sha256:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM fixed-properties transcript differs"
            )
        manufacturer = _yaml_property(fixed, "TPM2_PT_MANUFACTURER")
        firmware_1 = _yaml_property(fixed, "TPM2_PT_FIRMWARE_VERSION_1")
        firmware_2 = _yaml_property(fixed, "TPM2_PT_FIRMWARE_VERSION_2")
        if manufacturer != self.profile.tpm2_manufacturer or (
            (firmware_1 << 32) | firmware_2
        ) != self.profile.tpm2_firmware_version:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM manufacturer or firmware differs"
            )
        public = self._checked_command(
            (
                self.profile.tpm2_nvreadpublic_path,
                "--tcti",
                self.profile.tpm2_tcti,
                f"0x{self.profile.tpm2_nv_index:08x}",
            )
        )
        if hashlib.sha256(public).hexdigest() != self.profile.tpm2_nv_public_sha256:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM NV public transcript differs"
            )
        try:
            text = public.decode("ascii")
        except UnicodeDecodeError as exc:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM NV public transcript is not ASCII"
            ) from exc
        expected_handle = f"{self.profile.tpm2_nv_index:#x}:"
        name = _single_field(text, r"^\s*name:\s*([0-9a-f]{68})\s*$", "TPM NV Name")
        size = _single_field(text, r"^\s*size:\s*([0-9]+)\s*$", "TPM NV size")
        attributes = _single_field(
            text,
            r"^attributes:\s*$\n^\s+friendly:\s*([a-z0-9_|=]+)\s*$",
            "TPM NV friendly attributes",
        )
        if (
            text.splitlines()[0] != expected_handle
            or name != self.profile.tpm2_nv_name_hex
            or size != "8"
            or set(attributes.split("|")) != {"authread", "authwrite", "no_da", "nt=counter"}
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM NV counter public area differs"
            )

    def _read_counter_unlocked(self) -> int:
        output = self._checked_command(
            (
                self.profile.tpm2_nvread_path,
                "--tcti",
                self.profile.tpm2_tcti,
                "--hierarchy",
                f"0x{self.profile.tpm2_nv_index:08x}",
                "--auth",
                f"file:{self._tpm_auth_path}",
                "--print-yaml",
                f"0x{self.profile.tpm2_nv_index:08x}",
            )
        )
        match = re.fullmatch(rb"counter: ([0-9]+)\n", output)
        if match is None:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM NV counter output is not canonical"
            )
        value = int(match.group(1))
        if not 0 <= value <= _MAX_COUNTER:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM NV counter is outside the authority bound"
            )
        return value

    def current(self, journal_generation_id: str) -> int:
        if journal_generation_id != self.profile.journal_generation_id:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM NV read journal generation differs"
            )
        with self._lock:
            self._ensure_open()
            return self._read_counter_unlocked()

    def advance(
        self,
        journal_generation_id: str,
        expected_counter: int,
        request_sha256: str,
    ) -> int:
        if (
            journal_generation_id != self.profile.journal_generation_id
            or type(expected_counter) is not int
            or not 0 <= expected_counter < _MAX_COUNTER
            or type(request_sha256) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", request_sha256)
            or request_sha256 == "0" * 64
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "TPM NV advance request identity differs"
            )
        with self._lock:
            self._ensure_open()
            before = self._read_counter_unlocked()
            if before != expected_counter:
                raise Nano3FixtureK230MonotonicAuthorityProviderError(
                    "TPM NV counter differs before increment"
                )
            output = self._checked_command(
                (
                    self.profile.tpm2_nvincrement_path,
                    "--tcti",
                    self.profile.tpm2_tcti,
                    "--hierarchy",
                    f"0x{self.profile.tpm2_nv_index:08x}",
                    "--auth",
                    f"file:{self._tpm_auth_path}",
                    f"0x{self.profile.tpm2_nv_index:08x}",
                )
            )
            if output != b"":
                raise Nano3FixtureK230MonotonicAuthorityProviderError(
                    "TPM NV increment emitted unexpected output"
                )
            after = self._read_counter_unlocked()
            if after != expected_counter + 1:
                raise Nano3FixtureK230MonotonicAuthorityProviderError(
                    "TPM NV counter did not increment exactly once"
                )
            return after

    def sign(self, payload: bytes) -> bytes:
        if (
            type(payload) is not bytes
            or not payload
            or len(payload) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_MAX_SIGNING_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "YubiHSM signing payload is invalid or exceeds the device buffer"
            )
        with self._lock:
            self._ensure_open()
            return self._hsm.sign(payload)

    def _read_ptp_sample_unlocked(self) -> Nano3FixtureK230MonotonicAuthorityPtpSample:
        before = self._monotonic_ns()
        output = self._checked_command(
            (
                self.profile.pmc_path,
                "-u",
                "-b",
                "0",
                "-d",
                str(self.profile.ptp_domain_number),
                "-s",
                self.profile.ptp_uds_path,
                "GET TIME_STATUS_NP",
                "GET GRANDMASTER_SETTINGS_NP",
            )
        )
        after = self._monotonic_ns()
        if type(before) is not int or type(after) is not int or not 0 <= before <= after:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP monotonic query clock is invalid"
            )
        elapsed = after - before
        if elapsed > self.profile.ptp_max_query_round_trip_ns:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP management query exceeded its round-trip bound"
            )
        try:
            text = output.decode("ascii")
        except UnicodeDecodeError as exc:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP management output is not ASCII"
            ) from exc
        master_offset = int(
            _single_field(
                text,
                r"^\s*master_offset\s+(-?[0-9]+)\s*$",
                "PTP master offset",
            )
        )
        gm_present = _single_field(
            text, r"^\s*gmPresent\s+(true|false)\s*$", "PTP grandmaster presence"
        )
        gm_identity = _single_field(
            text,
            r"^\s*gmIdentity\s+([0-9a-f]{6}\.[0-9a-f]{4}\.[0-9a-f]{6})\s*$",
            "PTP grandmaster identity",
        )
        current_utc_offset = int(
            _single_field(
                text,
                r"^\s*currentUtcOffset\s+([0-9]+)\s*$",
                "PTP current UTC offset",
            )
        )
        expected_fields: Mapping[str, str] = {
            "leap61": "0",
            "leap59": "0",
            "currentUtcOffsetValid": "1",
            "ptpTimescale": "1",
            "timeTraceable": "1",
            "frequencyTraceable": "1",
        }
        for field_name, expected in expected_fields.items():
            actual = _single_field(
                text,
                rf"^\s*{field_name}\s+([01])\s*$",
                f"PTP {field_name}",
            )
            if actual != expected:
                raise Nano3FixtureK230MonotonicAuthorityProviderError(
                    f"PTP {field_name} differs"
                )
        time_source = int(
            _single_field(
                text,
                r"^\s*timeSource\s+0x([0-9a-fA-F]{2})\s*$",
                "PTP time source",
            ),
            16,
        )
        if (
            abs(master_offset) > self.profile.ptp_max_abs_master_offset_ns
            or gm_present != "true"
            or gm_identity != self.profile.ptp_grandmaster_identity
            or time_source != self.profile.ptp_time_source
            or not 1 <= current_utc_offset <= 255
        ):
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP lock, grandmaster, traceability, or offset differs"
            )
        tai_nanoseconds = self._phc_reader(self.profile.ptp_device_path)
        if type(tai_nanoseconds) is not int or tai_nanoseconds <= 0:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP PHC timestamp is invalid"
            )
        utc_nanoseconds = tai_nanoseconds - current_utc_offset * 1_000_000_000
        observed = utc_nanoseconds // 1_000_000_000
        if observed <= 0:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "PTP PHC UTC conversion is invalid"
            )
        uncertainty_ms = (self.profile.ptp_max_uncertainty_ns + 999_999) // 1_000_000
        return Nano3FixtureK230MonotonicAuthorityPtpSample(
            observed_at_utc=observed,
            uncertainty_ms=uncertainty_ms,
            master_offset_ns=master_offset,
            query_round_trip_ns=elapsed,
            current_utc_offset=current_utc_offset,
        )

    def trusted_time_clock(self) -> int:
        with self._lock:
            self._ensure_open()
            sample = self._read_ptp_sample_unlocked()
            self._last_ptp_sample = sample
            return sample.observed_at_utc

    def trusted_time_uncertainty(self) -> int:
        with self._lock:
            self._ensure_open()
            if self._last_ptp_sample is None:
                raise Nano3FixtureK230MonotonicAuthorityProviderError(
                    "PTP uncertainty requested without a live time sample"
                )
            return self._last_ptp_sample.uncertainty_ms

    def _ensure_open(self) -> None:
        if self._closed:
            raise Nano3FixtureK230MonotonicAuthorityProviderError(
                "authority hardware provider is closed"
            )

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            handle = getattr(self, "_hsm", None)
            if handle is not None:
                try:
                    handle.close()
                except Exception:
                    pass

    def __enter__(self) -> Nano3FixtureK230MonotonicAuthorityYubiHsmTpm2Ptp:
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        self.close()


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_MAX_SIGNING_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_COMMAND_TIMEOUT_SECONDS",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_MAX_COMMAND_OUTPUT_BYTES",
    "Nano3FixtureK230MonotonicAuthorityProviderError",
    "Nano3FixtureK230MonotonicAuthorityCommandResult",
    "Nano3FixtureK230MonotonicAuthorityPtpSample",
    "Nano3FixtureK230MonotonicAuthorityYubiHsmTpm2Ptp",
    "nano3_fixture_k230_monotonic_authority_ptp_sysfs_identity_bytes",
]
