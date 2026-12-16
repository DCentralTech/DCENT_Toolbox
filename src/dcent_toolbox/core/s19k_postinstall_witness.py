# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline S19k post-install witness and key-provisioning protocol candidate.

The S19k release image locks SSH on first boot and Dropbear generates its host
key lazily.  The pre-install Braiins host-key pin therefore cannot safely be
reused for the DCENT_OS reconnect, and accepting the first key seen on the
network would be TOFU.

This module supplies the host-side, transport-free half of a replacement:

* an offline release signature authorizes one exact capsule/unit/install scope;
* a per-unit Ed25519 witness public key is bound into that scope while its
  target-generated private key never leaves the unit;
* an exact client public key is preprovisioned for the locked release image;
* a short-lived random challenge can be issued once for that witness key; and
* a signed first-boot response binds the new Dropbear Ed25519 host key before
  any SSH client is allowed to trust it.

The response bytes may travel over an untrusted channel: their detached
signature, the externally pinned release key, and the exact scope joins are
the authority.  Successful verification writes a durable, no-replace receipt.
It does not reboot a unit, contact a network, authorize NAND mutation, or make
the overall S19k release ready.  The target provisioner/first-boot signer and
Buildroot integration remain separate reviewed work.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Final, Mapping, Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

__all__ = [
    "PINNED_RELEASE_PUBLIC_KEY_HEX",
    "POSTINSTALL_WITNESS_SOURCE_RELATIVE",
    "POSTINSTALL_WITNESS_CANDIDATE_IMPLEMENTED",
    "POSTINSTALL_WITNESS_PRODUCTION_APPROVED",
    "WITNESS_SCOPE_SCHEMA",
    "WITNESS_CHALLENGE_SCHEMA",
    "WITNESS_RESPONSE_SCHEMA",
    "WITNESS_RECEIPT_SCHEMA",
    "MAX_SCOPE_LIFETIME_SECONDS",
    "MAX_CHALLENGE_TTL_SECONDS",
    "S19kPostinstallWitnessError",
    "WitnessScopeAdmission",
    "WitnessChallenge",
    "postinstall_witness_contract",
    "build_witness_scope",
    "admit_witness_scope",
    "issue_witness_challenge",
    "build_witness_response_payload",
    "verify_and_consume_witness_response",
]


POSTINSTALL_WITNESS_SOURCE_RELATIVE: Final = (
    "projects/dcent-toolbox/src/dcent_toolbox/core/s19k_postinstall_witness.py"
)
POSTINSTALL_WITNESS_CANDIDATE_IMPLEMENTED: Final = True
POSTINSTALL_WITNESS_PRODUCTION_APPROVED: Final = False

PINNED_RELEASE_PUBLIC_KEY_HEX: Final = (
    "26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83"
)
BOARD_TARGET: Final = "am3-s19kpro"
SOURCE_LAYOUT: Final = "braiins-aml-s19k"
TARGET_IDENTITY_PROFILE: Final = "live88_two_bhb56903_slots_2_3"
HOST_KEY_ALGORITHM: Final = "ssh-ed25519"

WITNESS_CONTRACT_SCHEMA: Final = "dcent-toolbox.s19k-postinstall-witness-contract/v1"
WITNESS_SCOPE_SCHEMA: Final = "dcentos.s19k-postinstall-witness-scope/v1"
WITNESS_CHALLENGE_SCHEMA: Final = "dcentos.s19k-postinstall-witness-challenge/v1"
WITNESS_RESPONSE_SCHEMA: Final = "dcentos.s19k-postinstall-witness-response/v1"
WITNESS_RECEIPT_SCHEMA: Final = "dcentos.s19k-postinstall-witness-verification/v1"
WITNESS_KEY_CLAIM_SCHEMA: Final = "dcent-toolbox.s19k-witness-key-claim/v1"
WITNESS_CONSUME_CLAIM_SCHEMA: Final = "dcent-toolbox.s19k-witness-consume-claim/v1"

MAX_SCOPE_LIFETIME_SECONDS: Final = 24 * 60 * 60
MAX_CHALLENGE_TTL_SECONDS: Final = 10 * 60
_UTC_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
_OBSERVER_RE: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@+\-]{0,127}")
_ADMISSION_SEAL = object()


class S19kPostinstallWitnessError(RuntimeError):
    """A fail-closed scope, challenge, signature, replay, or custody refusal."""


def _canonical_json(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_hex(
    value: object,
    *,
    byte_count: int,
    label: str,
    reject_zero: bool = True,
) -> str:
    if (
        not isinstance(value, str)
        or len(value) != byte_count * 2
        or value != value.lower()
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise S19kPostinstallWitnessError(
            f"{label} must be lowercase {byte_count}-byte hex"
        )
    if reject_zero and set(value) == {"0"}:
        raise S19kPostinstallWitnessError(f"{label} must not be all zero")
    return value


def _require_sha256(value: object, label: str) -> str:
    return _require_hex(value, byte_count=32, label=label)


def _parse_utc(value: object, label: str) -> datetime:
    if not isinstance(value, str):
        raise S19kPostinstallWitnessError(f"{label} must be RFC3339-Z text")
    try:
        parsed = datetime.strptime(value, _UTC_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise S19kPostinstallWitnessError(
            f"{label} must be exact second-resolution RFC3339-Z"
        ) from exc
    if parsed.strftime(_UTC_FORMAT) != value:
        raise S19kPostinstallWitnessError(
            f"{label} must be canonical second-resolution RFC3339-Z"
        )
    return parsed


def _format_utc(value: datetime) -> str:
    if value.tzinfo is None:
        raise S19kPostinstallWitnessError("UTC time must be timezone-aware")
    return value.astimezone(timezone.utc).replace(microsecond=0).strftime(_UTC_FORMAT)


def _decode_signature(value: Union[bytes, str], label: str) -> bytes:
    if isinstance(value, bytes):
        if len(value) == 64:
            return value
        try:
            text = value.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise S19kPostinstallWitnessError(f"{label} is not raw or hex Ed25519") from exc
    elif isinstance(value, str):
        text = value.strip()
    else:
        raise S19kPostinstallWitnessError(f"{label} is not raw or hex Ed25519")
    try:
        decoded = bytes.fromhex(text)
    except ValueError as exc:
        raise S19kPostinstallWitnessError(f"{label} is not raw or hex Ed25519") from exc
    if len(decoded) != 64 or text != text.lower() or len(text) != 128:
        raise S19kPostinstallWitnessError(f"{label} is not an exact Ed25519 signature")
    return decoded


def _verify_ed25519(public_key_hex: str, signature: bytes, message: bytes, label: str) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(
            signature, message
        )
    except (InvalidSignature, ValueError) as exc:
        raise S19kPostinstallWitnessError(f"{label} signature is untrusted") from exc


_SCOPE_KEYS: Final = frozenset(
    {
        "schema",
        "board_target",
        "source_layout",
        "target_identity_profile",
        "capsule_sha256",
        "rootfs_sha256",
        "unit_identity_sha256",
        "preinstall_host_key_algorithm",
        "preinstall_host_key_sha256",
        "install_scope_id",
        "install_request_sha256",
        "witness_key_mode",
        "witness_public_key_hex",
        "authorized_client_public_key_hex",
        "first_boot_host_key_mode",
        "expected_first_boot_host_key_public_hex",
        "authorized_utc",
        "expires_utc",
        "release_private_key_loaded_by_toolbox",
        "authorizes_install",
        "authorizes_reboot",
        "scope_id",
    }
)


def _validate_scope(scope: Mapping[str, object]) -> None:
    if set(scope) != _SCOPE_KEYS:
        raise S19kPostinstallWitnessError("witness scope key set is not exact v1")
    if scope.get("schema") != WITNESS_SCOPE_SCHEMA:
        raise S19kPostinstallWitnessError("witness scope schema mismatch")
    if scope.get("board_target") != BOARD_TARGET:
        raise S19kPostinstallWitnessError("witness scope board target is not exact S19k Pro")
    if scope.get("source_layout") != SOURCE_LAYOUT:
        raise S19kPostinstallWitnessError("witness scope is not the reviewed Braiins source")
    if scope.get("target_identity_profile") != TARGET_IDENTITY_PROFILE:
        raise S19kPostinstallWitnessError("witness scope target identity profile is unapproved")
    for name in (
        "capsule_sha256",
        "rootfs_sha256",
        "unit_identity_sha256",
        "preinstall_host_key_sha256",
        "install_scope_id",
        "install_request_sha256",
    ):
        _require_sha256(scope.get(name), name)
    if scope.get("preinstall_host_key_algorithm") != HOST_KEY_ALGORITHM:
        raise S19kPostinstallWitnessError("preinstall host key algorithm must be ssh-ed25519")
    if scope.get("witness_key_mode") != "target-generated-ed25519-private-never-exported":
        raise S19kPostinstallWitnessError("witness key mode is not the reviewed per-unit mode")
    witness_key = _require_hex(
        scope.get("witness_public_key_hex"), byte_count=32, label="witness_public_key_hex"
    )
    client_key = _require_hex(
        scope.get("authorized_client_public_key_hex"),
        byte_count=32,
        label="authorized_client_public_key_hex",
    )
    if witness_key == client_key:
        raise S19kPostinstallWitnessError("witness and SSH client keys must be independent")
    preinstall_host_sha = str(scope["preinstall_host_key_sha256"])
    if _sha256(bytes.fromhex(witness_key)) == preinstall_host_sha:
        raise S19kPostinstallWitnessError("witness key must be independent of the stock host key")
    if _sha256(bytes.fromhex(client_key)) == preinstall_host_sha:
        raise S19kPostinstallWitnessError("SSH client key must be independent of the stock host key")
    expected_host = scope.get("expected_first_boot_host_key_public_hex")
    host_mode = scope.get("first_boot_host_key_mode")
    if expected_host is None:
        if host_mode != "signed-firstboot-binding":
            raise S19kPostinstallWitnessError("deferred first-boot host key mode mismatch")
    else:
        expected_host = _require_hex(
            expected_host, byte_count=32, label="expected_first_boot_host_key_public_hex"
        )
        if host_mode != "preprovisioned-exact":
            raise S19kPostinstallWitnessError("preprovisioned first-boot host key mode mismatch")
        if expected_host in {witness_key, client_key}:
            raise S19kPostinstallWitnessError("first-boot, witness, and client keys must be distinct")
        if _sha256(bytes.fromhex(expected_host)) == preinstall_host_sha:
            raise S19kPostinstallWitnessError(
                "first-boot host key must not silently reuse the stock host identity"
            )
    authorized = _parse_utc(scope.get("authorized_utc"), "authorized_utc")
    expires = _parse_utc(scope.get("expires_utc"), "expires_utc")
    lifetime = int((expires - authorized).total_seconds())
    if lifetime <= 0 or lifetime > MAX_SCOPE_LIFETIME_SECONDS:
        raise S19kPostinstallWitnessError("witness scope lifetime is empty or over 24 hours")
    if scope.get("release_private_key_loaded_by_toolbox") is not False:
        raise S19kPostinstallWitnessError("Toolbox must never load the release private key")
    if scope.get("authorizes_install") is not False or scope.get("authorizes_reboot") is not False:
        raise S19kPostinstallWitnessError("witness scope must not authorize install or reboot")
    scope_id = _require_sha256(scope.get("scope_id"), "scope_id")
    unsigned = dict(scope)
    unsigned.pop("scope_id")
    if scope_id != _sha256(_canonical_json(unsigned)):
        raise S19kPostinstallWitnessError("witness scope_id does not self-bind")


@dataclass(frozen=True)
class WitnessScopeAdmission:
    """Verified, exact witness scope; cannot be constructed as authority by callers."""

    scope_id: str
    scope_bytes: bytes = field(repr=False)
    scope_signature_sha256: str
    capsule_sha256: str
    rootfs_sha256: str
    unit_identity_sha256: str
    preinstall_host_key_sha256: str
    install_scope_id: str
    install_request_sha256: str
    witness_public_key_hex: str
    authorized_client_public_key_hex: str
    expected_first_boot_host_key_public_hex: Optional[str]
    authorized_utc: str
    expires_utc: str
    production_release_key_verified: bool
    _seal: object = field(repr=False, compare=False)


@dataclass(frozen=True)
class WitnessChallenge:
    """Durably issued one-use challenge."""

    challenge_id: str
    scope_id: str
    raw: bytes = field(repr=False)
    path: Path
    nonce_hex: str
    issued_utc: str
    expires_utc: str


def postinstall_witness_contract() -> dict[str, object]:
    """Return non-authorizing implementation and integration metadata."""

    return {
        "schema": WITNESS_CONTRACT_SCHEMA,
        "source": POSTINSTALL_WITNESS_SOURCE_RELATIVE,
        "candidate_implemented": POSTINSTALL_WITNESS_CANDIDATE_IMPLEMENTED,
        "production_approved": POSTINSTALL_WITNESS_PRODUCTION_APPROVED,
        "production_execution_ready": False,
        "target_provisioner_implemented": False,
        "buildroot_firstboot_signer_integrated": False,
        "host_custody_one_use_implemented": True,
        "target_signer_one_use_implemented": False,
        "target_known_answer_test_verified": False,
        "capsule_or_per_unit_scope_integration_complete": False,
        "executor_integration_complete": False,
        "release_gate_integration_complete": False,
        "initial_state": "blocked_until_independently_witnessed",
        "scope": (
            "exact capsule+rootfs+unit+preinstall-host-key+install-request+"
            "per-unit-witness-key+authorized-client-key+first-boot-host-key"
        ),
        "no_tofu": True,
        "one_use": "durable witness-key claim plus durable challenge consume claim",
        "bounded_time_seconds": MAX_CHALLENGE_TTL_SECONDS,
        "untrusted_response_transport_allowed": True,
        "online_release_private_key_loaded": False,
        "authorizes_execution": False,
        "authorizes_install": False,
        "authorizes_mutation": False,
        "authorizes_nand_write": False,
        "authorizes_reboot": False,
        "performs_reboot": False,
        "contacts_target": False,
        "contacts_network": False,
        "remaining_blockers": [
            "generate and retain the witness private key only on the exact preinstall unit",
            "bind the signed per-unit scope into offline stage1 authorization custody",
            "preprovision the exact client key and first-boot challenge without exposing private keys",
            "integrate a release-locked O_EXCL one-shot Buildroot signer before SSH trust is admitted",
            "make the target signer refuse a second response and retain its consumed marker",
            "complete ARM target KAT and an independently retained cold-boot witness",
            "review and pin this source in the executor and release gate",
        ],
    }


def build_witness_scope(
    *,
    capsule_sha256: str,
    rootfs_sha256: str,
    unit_identity_sha256: str,
    preinstall_host_key_sha256: str,
    install_scope_id: str,
    install_request_sha256: str,
    witness_public_key_hex: str,
    authorized_client_public_key_hex: str,
    authorized_utc: str,
    expires_utc: str,
    expected_first_boot_host_key_public_hex: Optional[str] = None,
) -> bytes:
    """Build canonical scope bytes for a separate offline release signer.

    This function never accepts or opens a private key and the returned scope
    explicitly carries no install or reboot authority.
    """

    scope: dict[str, object] = {
        "schema": WITNESS_SCOPE_SCHEMA,
        "board_target": BOARD_TARGET,
        "source_layout": SOURCE_LAYOUT,
        "target_identity_profile": TARGET_IDENTITY_PROFILE,
        "capsule_sha256": capsule_sha256,
        "rootfs_sha256": rootfs_sha256,
        "unit_identity_sha256": unit_identity_sha256,
        "preinstall_host_key_algorithm": HOST_KEY_ALGORITHM,
        "preinstall_host_key_sha256": preinstall_host_key_sha256,
        "install_scope_id": install_scope_id,
        "install_request_sha256": install_request_sha256,
        "witness_key_mode": "target-generated-ed25519-private-never-exported",
        "witness_public_key_hex": witness_public_key_hex,
        "authorized_client_public_key_hex": authorized_client_public_key_hex,
        "first_boot_host_key_mode": (
            "preprovisioned-exact"
            if expected_first_boot_host_key_public_hex is not None
            else "signed-firstboot-binding"
        ),
        "expected_first_boot_host_key_public_hex": expected_first_boot_host_key_public_hex,
        "authorized_utc": authorized_utc,
        "expires_utc": expires_utc,
        "release_private_key_loaded_by_toolbox": False,
        "authorizes_install": False,
        "authorizes_reboot": False,
    }
    scope["scope_id"] = _sha256(_canonical_json(scope))
    _validate_scope(scope)
    return _canonical_json(scope)


def admit_witness_scope(
    scope_bytes: bytes,
    detached_signature: Union[bytes, str],
    *,
    now_utc: str,
    expected_release_public_key_hex: str = PINNED_RELEASE_PUBLIC_KEY_HEX,
    allow_nonproduction_test_key: bool = False,
) -> WitnessScopeAdmission:
    """Verify a release-signed scope against an external trust anchor.

    The default accepts only the production pin.  Tests may opt into a
    non-production key explicitly; that fact is carried in the sealed
    admission and can never yield a production receipt classification.
    """

    if not isinstance(scope_bytes, bytes) or len(scope_bytes) > 16 * 1024:
        raise S19kPostinstallWitnessError("witness scope bytes are missing or oversized")
    try:
        scope = json.loads(scope_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S19kPostinstallWitnessError("witness scope is not ASCII JSON") from exc
    if not isinstance(scope, dict) or scope_bytes != _canonical_json(scope):
        raise S19kPostinstallWitnessError("witness scope is not canonical JSON")
    _validate_scope(scope)
    now = _parse_utc(now_utc, "now_utc")
    if now < _parse_utc(scope["authorized_utc"], "authorized_utc"):
        raise S19kPostinstallWitnessError("witness scope is not active yet")
    if now > _parse_utc(scope["expires_utc"], "expires_utc"):
        raise S19kPostinstallWitnessError("witness scope has expired")
    release_key = _require_hex(
        expected_release_public_key_hex,
        byte_count=32,
        label="expected_release_public_key_hex",
    )
    production_key = release_key == PINNED_RELEASE_PUBLIC_KEY_HEX
    if not production_key and not allow_nonproduction_test_key:
        raise S19kPostinstallWitnessError("non-production release key is not admitted")
    signature = _decode_signature(detached_signature, "witness scope")
    _verify_ed25519(release_key, signature, scope_bytes, "witness scope")
    return WitnessScopeAdmission(
        scope_id=str(scope["scope_id"]),
        scope_bytes=scope_bytes,
        scope_signature_sha256=_sha256(signature),
        capsule_sha256=str(scope["capsule_sha256"]),
        rootfs_sha256=str(scope["rootfs_sha256"]),
        unit_identity_sha256=str(scope["unit_identity_sha256"]),
        preinstall_host_key_sha256=str(scope["preinstall_host_key_sha256"]),
        install_scope_id=str(scope["install_scope_id"]),
        install_request_sha256=str(scope["install_request_sha256"]),
        witness_public_key_hex=str(scope["witness_public_key_hex"]),
        authorized_client_public_key_hex=str(scope["authorized_client_public_key_hex"]),
        expected_first_boot_host_key_public_hex=(
            str(scope["expected_first_boot_host_key_public_hex"])
            if scope["expected_first_boot_host_key_public_hex"] is not None
            else None
        ),
        authorized_utc=str(scope["authorized_utc"]),
        expires_utc=str(scope["expires_utc"]),
        production_release_key_verified=production_key,
        _seal=_ADMISSION_SEAL,
    )


def _require_state_dir(path: Union[str, Path]) -> Path:
    state_dir = Path(path)
    if state_dir.is_symlink() or not state_dir.is_dir():
        raise S19kPostinstallWitnessError("witness state directory is missing or indirect")
    return state_dir


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        descriptor = os.open(str(path), flags)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        # Windows does not permit fsync on a directory handle. The file itself
        # was still opened O_EXCL, flushed, and fsynced before this best effort.
        pass
    finally:
        os.close(descriptor)


def _write_new(path: Path, payload: bytes, label: str) -> None:
    if path.is_symlink() or path.exists():
        raise S19kPostinstallWitnessError(f"{label} already exists; refusing reuse")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(str(path), flags, 0o600)
    except FileExistsError as exc:
        raise S19kPostinstallWitnessError(f"{label} already exists; refusing reuse") from exc
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        # Never unlink an authority/claim artifact after opening it. A partial
        # no-replace file is terminal fail-closed evidence for operator review.
        raise
    _fsync_directory(path.parent)


_CHALLENGE_KEYS: Final = frozenset(
    {
        "schema",
        "scope_id",
        "capsule_sha256",
        "rootfs_sha256",
        "unit_identity_sha256",
        "preinstall_host_key_sha256",
        "witness_public_key_hex",
        "authorized_client_public_key_hex",
        "observer_id",
        "nonce_hex",
        "issued_utc",
        "expires_utc",
        "authorizes_reboot",
        "authorizes_mutation",
        "challenge_id",
    }
)


def _validate_challenge(challenge: Mapping[str, object]) -> None:
    if set(challenge) != _CHALLENGE_KEYS or challenge.get("schema") != WITNESS_CHALLENGE_SCHEMA:
        raise S19kPostinstallWitnessError("witness challenge key set or schema is not exact v1")
    for name in (
        "scope_id",
        "capsule_sha256",
        "rootfs_sha256",
        "unit_identity_sha256",
        "preinstall_host_key_sha256",
    ):
        _require_sha256(challenge.get(name), name)
    _require_hex(
        challenge.get("witness_public_key_hex"),
        byte_count=32,
        label="witness_public_key_hex",
    )
    _require_hex(
        challenge.get("authorized_client_public_key_hex"),
        byte_count=32,
        label="authorized_client_public_key_hex",
    )
    _require_hex(challenge.get("nonce_hex"), byte_count=32, label="nonce_hex")
    observer_id = challenge.get("observer_id")
    if not isinstance(observer_id, str) or _OBSERVER_RE.fullmatch(observer_id) is None:
        raise S19kPostinstallWitnessError("observer_id is not a bounded stable identifier")
    issued = _parse_utc(challenge.get("issued_utc"), "issued_utc")
    expires = _parse_utc(challenge.get("expires_utc"), "expires_utc")
    ttl = int((expires - issued).total_seconds())
    if ttl <= 0 or ttl > MAX_CHALLENGE_TTL_SECONDS:
        raise S19kPostinstallWitnessError("challenge TTL is empty or exceeds ten minutes")
    if challenge.get("authorizes_reboot") is not False:
        raise S19kPostinstallWitnessError("witness challenge must not authorize reboot")
    if challenge.get("authorizes_mutation") is not False:
        raise S19kPostinstallWitnessError("witness challenge must not authorize mutation")
    challenge_id = _require_sha256(challenge.get("challenge_id"), "challenge_id")
    unsigned = dict(challenge)
    unsigned.pop("challenge_id")
    if challenge_id != _sha256(_canonical_json(unsigned)):
        raise S19kPostinstallWitnessError("challenge_id does not self-bind")


def _require_admission(admission: WitnessScopeAdmission) -> None:
    if not isinstance(admission, WitnessScopeAdmission) or admission._seal is not _ADMISSION_SEAL:
        raise S19kPostinstallWitnessError("witness scope admission is not verifier-sealed")


def issue_witness_challenge(
    admission: WitnessScopeAdmission,
    state_dir: Union[str, Path],
    *,
    observer_id: str,
    now_utc: str,
    ttl_seconds: int = 300,
    nonce_hex: Optional[str] = None,
) -> WitnessChallenge:
    """Issue one durable challenge and permanently claim the witness key."""

    _require_admission(admission)
    directory = _require_state_dir(state_dir)
    now = _parse_utc(now_utc, "now_utc")
    if now < _parse_utc(admission.authorized_utc, "authorized_utc"):
        raise S19kPostinstallWitnessError("witness scope is not active yet")
    if now > _parse_utc(admission.expires_utc, "expires_utc"):
        raise S19kPostinstallWitnessError("witness scope expired before challenge issue")
    if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool):
        raise S19kPostinstallWitnessError("challenge TTL must be an integer")
    if ttl_seconds <= 0 or ttl_seconds > MAX_CHALLENGE_TTL_SECONDS:
        raise S19kPostinstallWitnessError("challenge TTL must be 1..600 seconds")
    if _OBSERVER_RE.fullmatch(observer_id) is None:
        raise S19kPostinstallWitnessError("observer_id is not a bounded stable identifier")
    nonce = (
        secrets.token_bytes(32).hex()
        if nonce_hex is None
        else _require_hex(nonce_hex, byte_count=32, label="nonce_hex")
    )
    scope_expiry = _parse_utc(admission.expires_utc, "expires_utc")
    challenge_expiry = now + timedelta(seconds=ttl_seconds)
    if challenge_expiry > scope_expiry:
        raise S19kPostinstallWitnessError("challenge would outlive its signed witness scope")
    challenge: dict[str, object] = {
        "schema": WITNESS_CHALLENGE_SCHEMA,
        "scope_id": admission.scope_id,
        "capsule_sha256": admission.capsule_sha256,
        "rootfs_sha256": admission.rootfs_sha256,
        "unit_identity_sha256": admission.unit_identity_sha256,
        "preinstall_host_key_sha256": admission.preinstall_host_key_sha256,
        "witness_public_key_hex": admission.witness_public_key_hex,
        "authorized_client_public_key_hex": admission.authorized_client_public_key_hex,
        "observer_id": observer_id,
        "nonce_hex": nonce,
        "issued_utc": _format_utc(now),
        "expires_utc": _format_utc(challenge_expiry),
        "authorizes_reboot": False,
        "authorizes_mutation": False,
    }
    challenge["challenge_id"] = _sha256(_canonical_json(challenge))
    _validate_challenge(challenge)
    challenge_raw = _canonical_json(challenge)

    witness_key_sha = _sha256(bytes.fromhex(admission.witness_public_key_hex))
    key_claim = {
        "schema": WITNESS_KEY_CLAIM_SCHEMA,
        "witness_public_key_sha256": witness_key_sha,
        "scope_id": admission.scope_id,
        "capsule_sha256": admission.capsule_sha256,
        "unit_identity_sha256": admission.unit_identity_sha256,
        "challenge_id": challenge["challenge_id"],
        "claimed_utc": _format_utc(now),
        "one_use": True,
        "authorizes_reboot": False,
        "authorizes_mutation": False,
    }
    key_claim_path = directory / f"witness-key-{witness_key_sha}.claim.json"
    _write_new(key_claim_path, _canonical_json(key_claim), "witness-key claim")
    challenge_path = directory / f"challenge-{challenge['challenge_id']}.json"
    _write_new(challenge_path, challenge_raw, "witness challenge")
    return WitnessChallenge(
        challenge_id=str(challenge["challenge_id"]),
        scope_id=admission.scope_id,
        raw=challenge_raw,
        path=challenge_path,
        nonce_hex=nonce,
        issued_utc=str(challenge["issued_utc"]),
        expires_utc=str(challenge["expires_utc"]),
    )


_RESPONSE_KEYS: Final = frozenset(
    {
        "schema",
        "challenge_id",
        "scope_id",
        "capsule_sha256",
        "rootfs_sha256",
        "unit_identity_sha256",
        "preinstall_host_key_sha256",
        "witness_public_key_hex",
        "authorized_client_public_key_hex",
        "challenge_nonce_hex",
        "observed_board_target",
        "observed_target_identity_profile",
        "first_boot_host_key_algorithm",
        "first_boot_host_key_public_hex",
        "boot_id_sha256",
        "stage1_install_receipt_sha256",
        "release_image_marker_observed",
        "ssh_gate_state",
        "postinstall_state",
        "reboot_initiated_by_witness",
        "mutation_performed_by_witness",
    }
)


def _load_challenge_bytes(raw: bytes) -> dict[str, object]:
    try:
        challenge = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S19kPostinstallWitnessError("witness challenge is not ASCII JSON") from exc
    if not isinstance(challenge, dict) or raw != _canonical_json(challenge):
        raise S19kPostinstallWitnessError("witness challenge is not canonical JSON")
    _validate_challenge(challenge)
    return challenge


def build_witness_response_payload(
    challenge_bytes: bytes,
    *,
    first_boot_host_key_public_hex: str,
    boot_id_sha256: str,
    stage1_install_receipt_sha256: str,
) -> bytes:
    """Build the exact payload a target-side first-boot helper must sign.

    This encoder contains no signer and accepts no private key. The future
    target helper must independently reproduce these canonical bytes.
    """

    challenge = _load_challenge_bytes(challenge_bytes)
    host_key = _require_hex(
        first_boot_host_key_public_hex,
        byte_count=32,
        label="first_boot_host_key_public_hex",
    )
    _require_sha256(boot_id_sha256, "boot_id_sha256")
    _require_sha256(stage1_install_receipt_sha256, "stage1_install_receipt_sha256")
    if host_key in {
        challenge["witness_public_key_hex"],
        challenge["authorized_client_public_key_hex"],
    }:
        raise S19kPostinstallWitnessError(
            "first-boot host key must be distinct from witness and SSH client keys"
        )
    if _sha256(bytes.fromhex(host_key)) == challenge["preinstall_host_key_sha256"]:
        raise S19kPostinstallWitnessError(
            "first-boot host key must not silently reuse the preinstall host identity"
        )
    response = {
        "schema": WITNESS_RESPONSE_SCHEMA,
        "challenge_id": challenge["challenge_id"],
        "scope_id": challenge["scope_id"],
        "capsule_sha256": challenge["capsule_sha256"],
        "rootfs_sha256": challenge["rootfs_sha256"],
        "unit_identity_sha256": challenge["unit_identity_sha256"],
        "preinstall_host_key_sha256": challenge["preinstall_host_key_sha256"],
        "witness_public_key_hex": challenge["witness_public_key_hex"],
        "authorized_client_public_key_hex": challenge["authorized_client_public_key_hex"],
        "challenge_nonce_hex": challenge["nonce_hex"],
        "observed_board_target": BOARD_TARGET,
        "observed_target_identity_profile": TARGET_IDENTITY_PROFILE,
        "first_boot_host_key_algorithm": HOST_KEY_ALGORITHM,
        "first_boot_host_key_public_hex": host_key,
        "boot_id_sha256": boot_id_sha256,
        "stage1_install_receipt_sha256": stage1_install_receipt_sha256,
        "release_image_marker_observed": True,
        "ssh_gate_state": "enabled-by-keys",
        "postinstall_state": "dcentos-release-locked-firstboot",
        "reboot_initiated_by_witness": False,
        "mutation_performed_by_witness": False,
    }
    return _canonical_json(response)


def _load_response_bytes(raw: bytes) -> dict[str, object]:
    if not isinstance(raw, bytes) or len(raw) > 16 * 1024:
        raise S19kPostinstallWitnessError("witness response is missing or oversized")
    try:
        response = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S19kPostinstallWitnessError("witness response is not ASCII JSON") from exc
    if not isinstance(response, dict) or raw != _canonical_json(response):
        raise S19kPostinstallWitnessError("witness response is not canonical JSON")
    if set(response) != _RESPONSE_KEYS or response.get("schema") != WITNESS_RESPONSE_SCHEMA:
        raise S19kPostinstallWitnessError("witness response key set or schema is not exact v1")
    for name in (
        "challenge_id",
        "scope_id",
        "capsule_sha256",
        "rootfs_sha256",
        "unit_identity_sha256",
        "preinstall_host_key_sha256",
        "boot_id_sha256",
        "stage1_install_receipt_sha256",
    ):
        _require_sha256(response.get(name), name)
    for name in (
        "witness_public_key_hex",
        "authorized_client_public_key_hex",
        "challenge_nonce_hex",
        "first_boot_host_key_public_hex",
    ):
        _require_hex(response.get(name), byte_count=32, label=name)
    if response.get("observed_board_target") != BOARD_TARGET:
        raise S19kPostinstallWitnessError("response board target is not exact S19k Pro")
    if response.get("observed_target_identity_profile") != TARGET_IDENTITY_PROFILE:
        raise S19kPostinstallWitnessError("response target identity profile is unapproved")
    if response.get("first_boot_host_key_algorithm") != HOST_KEY_ALGORITHM:
        raise S19kPostinstallWitnessError("first-boot host key algorithm is not ssh-ed25519")
    if response.get("release_image_marker_observed") is not True:
        raise S19kPostinstallWitnessError("release-image marker was not observed")
    if response.get("ssh_gate_state") != "enabled-by-keys":
        raise S19kPostinstallWitnessError("release SSH was not enabled by preprovisioned keys")
    if response.get("postinstall_state") != "dcentos-release-locked-firstboot":
        raise S19kPostinstallWitnessError("response does not name the exact first-boot state")
    if response.get("reboot_initiated_by_witness") is not False:
        raise S19kPostinstallWitnessError("witness must never claim it initiated reboot")
    if response.get("mutation_performed_by_witness") is not False:
        raise S19kPostinstallWitnessError("witness must never perform or claim mutation")
    return response


def _load_key_claim(
    path: Path,
    admission: WitnessScopeAdmission,
    challenge_id: str,
    claimed_utc: str,
) -> str:
    if path.is_symlink() or not path.is_file():
        raise S19kPostinstallWitnessError("durable one-use witness-key claim is missing")
    raw = path.read_bytes()
    try:
        claim = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S19kPostinstallWitnessError("witness-key claim is not ASCII JSON") from exc
    if not isinstance(claim, dict) or raw != _canonical_json(claim):
        raise S19kPostinstallWitnessError("witness-key claim is not canonical JSON")
    expected = {
        "schema": WITNESS_KEY_CLAIM_SCHEMA,
        "witness_public_key_sha256": _sha256(bytes.fromhex(admission.witness_public_key_hex)),
        "scope_id": admission.scope_id,
        "capsule_sha256": admission.capsule_sha256,
        "unit_identity_sha256": admission.unit_identity_sha256,
        "challenge_id": challenge_id,
        "claimed_utc": claimed_utc,
        "one_use": True,
        "authorizes_reboot": False,
        "authorizes_mutation": False,
    }
    _parse_utc(claim.get("claimed_utc"), "claimed_utc")
    if claim != expected:
        raise S19kPostinstallWitnessError("witness-key claim exact scope join failed")
    return _sha256(raw)


def verify_and_consume_witness_response(
    admission: WitnessScopeAdmission,
    challenge_path: Union[str, Path],
    response_bytes: bytes,
    detached_signature: Union[bytes, str],
    state_dir: Union[str, Path],
    *,
    now_utc: str,
) -> dict[str, object]:
    """Verify one signed response, consume its challenge, and seal a receipt."""

    _require_admission(admission)
    directory = _require_state_dir(state_dir)
    challenge_file = Path(challenge_path)
    if challenge_file.is_symlink() or not challenge_file.is_file():
        raise S19kPostinstallWitnessError("witness challenge file is missing or indirect")
    if challenge_file.parent.resolve() != directory.resolve():
        raise S19kPostinstallWitnessError("witness challenge is outside its custody directory")
    challenge_raw = challenge_file.read_bytes()
    challenge = _load_challenge_bytes(challenge_raw)
    expected_challenge_name = f"challenge-{challenge['challenge_id']}.json"
    if challenge_file.name != expected_challenge_name:
        raise S19kPostinstallWitnessError("witness challenge filename does not bind its ID")
    exact_challenge_joins = {
        "scope_id": admission.scope_id,
        "capsule_sha256": admission.capsule_sha256,
        "rootfs_sha256": admission.rootfs_sha256,
        "unit_identity_sha256": admission.unit_identity_sha256,
        "preinstall_host_key_sha256": admission.preinstall_host_key_sha256,
        "witness_public_key_hex": admission.witness_public_key_hex,
        "authorized_client_public_key_hex": admission.authorized_client_public_key_hex,
    }
    for name, expected in exact_challenge_joins.items():
        if challenge.get(name) != expected:
            raise S19kPostinstallWitnessError(f"challenge {name} does not join signed scope")
    now = _parse_utc(now_utc, "now_utc")
    if now < _parse_utc(challenge["issued_utc"], "issued_utc"):
        raise S19kPostinstallWitnessError("challenge is not active yet")
    if now > _parse_utc(challenge["expires_utc"], "expires_utc"):
        raise S19kPostinstallWitnessError("challenge expired before independent verification")
    if now > _parse_utc(admission.expires_utc, "scope expires_utc"):
        raise S19kPostinstallWitnessError("signed witness scope expired before verification")

    witness_key_sha = _sha256(bytes.fromhex(admission.witness_public_key_hex))
    key_claim_path = directory / f"witness-key-{witness_key_sha}.claim.json"
    key_claim_sha = _load_key_claim(
        key_claim_path,
        admission,
        str(challenge["challenge_id"]),
        str(challenge["issued_utc"]),
    )

    response = _load_response_bytes(response_bytes)
    exact_response_joins = {
        "challenge_id": challenge["challenge_id"],
        "scope_id": admission.scope_id,
        "capsule_sha256": admission.capsule_sha256,
        "rootfs_sha256": admission.rootfs_sha256,
        "unit_identity_sha256": admission.unit_identity_sha256,
        "preinstall_host_key_sha256": admission.preinstall_host_key_sha256,
        "witness_public_key_hex": admission.witness_public_key_hex,
        "authorized_client_public_key_hex": admission.authorized_client_public_key_hex,
        "challenge_nonce_hex": challenge["nonce_hex"],
    }
    for name, expected in exact_response_joins.items():
        if response.get(name) != expected:
            raise S19kPostinstallWitnessError(f"response {name} does not join challenge/scope")
    first_boot_public = str(response["first_boot_host_key_public_hex"])
    if first_boot_public in {
        admission.witness_public_key_hex,
        admission.authorized_client_public_key_hex,
    }:
        raise S19kPostinstallWitnessError(
            "response first-boot host key must be distinct from witness and SSH client keys"
        )
    first_boot_sha = _sha256(bytes.fromhex(first_boot_public))
    if first_boot_sha == admission.preinstall_host_key_sha256:
        raise S19kPostinstallWitnessError("response reuses the preinstall host identity")
    expected_first_boot = admission.expected_first_boot_host_key_public_hex
    if expected_first_boot is not None and first_boot_public != expected_first_boot:
        raise S19kPostinstallWitnessError("response first-boot host key mismatches signed pin")
    signature = _decode_signature(detached_signature, "witness response")
    _verify_ed25519(
        admission.witness_public_key_hex,
        signature,
        response_bytes,
        "witness response",
    )

    response_sha = _sha256(response_bytes)
    consume_claim = {
        "schema": WITNESS_CONSUME_CLAIM_SCHEMA,
        "challenge_id": challenge["challenge_id"],
        "scope_id": admission.scope_id,
        "response_sha256": response_sha,
        "response_signature_sha256": _sha256(signature),
        "consumed_utc": _format_utc(now),
        "authorizes_reboot": False,
        "authorizes_mutation": False,
    }
    consume_path = directory / f"consume-{challenge['challenge_id']}.claim.json"
    consume_claim_raw = _canonical_json(consume_claim)
    _write_new(consume_path, consume_claim_raw, "witness consume claim")

    receipt: dict[str, object] = {
        "schema": WITNESS_RECEIPT_SCHEMA,
        "classification": (
            "postinstall-witness-verified-other-release-gates-required"
            if admission.production_release_key_verified
            else "test-key-witness-verified-nonproduction"
        ),
        "scope_id": admission.scope_id,
        "challenge_id": challenge["challenge_id"],
        "capsule_sha256": admission.capsule_sha256,
        "rootfs_sha256": admission.rootfs_sha256,
        "unit_identity_sha256": admission.unit_identity_sha256,
        "preinstall_host_key_sha256": admission.preinstall_host_key_sha256,
        "first_boot_host_key_algorithm": HOST_KEY_ALGORITHM,
        "first_boot_host_key_public_hex": first_boot_public,
        "first_boot_host_key_sha256": first_boot_sha,
        "authorized_client_public_key_hex": admission.authorized_client_public_key_hex,
        "witness_public_key_hex": admission.witness_public_key_hex,
        "scope_signature_sha256": admission.scope_signature_sha256,
        "witness_key_claim_sha256": key_claim_sha,
        "challenge_sha256": _sha256(challenge_raw),
        "response_sha256": response_sha,
        "response_signature_sha256": _sha256(signature),
        "consume_claim_sha256": _sha256(consume_claim_raw),
        "boot_id_sha256": response["boot_id_sha256"],
        "stage1_install_receipt_sha256": response["stage1_install_receipt_sha256"],
        "observer_id": challenge["observer_id"],
        "recorded_utc": _format_utc(now),
        "production_release_key_verified": admission.production_release_key_verified,
        "witness_signature_verified": True,
        "exact_scope_join_verified": True,
        "challenge_fresh_at_verification": True,
        "challenge_consumed": True,
        "witness_key_one_use_claimed": True,
        "independent_postinstall_witness_verified": True,
        "first_boot_ssh_host_key_admitted_without_tofu": True,
        "release_ready": False,
        "production_install_complete": False,
        "install_authority_granted": False,
        "mutation_authority_granted": False,
        "nand_write_authorized": False,
        "reboot_authority_granted": False,
        "reboot_performed": False,
        "live_hardware_contacted_by_verifier": False,
        "network_contacted_by_verifier": False,
    }
    receipt["verification_id"] = _sha256(_canonical_json(receipt))
    receipt_path = directory / f"witness-{challenge['challenge_id']}.receipt.json"
    _write_new(receipt_path, _canonical_json(receipt), "witness verification receipt")
    return receipt
