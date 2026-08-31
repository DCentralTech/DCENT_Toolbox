# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Signed, purpose-separated authorization for Nano 3 factory recovery.

This rail is intentionally independent from the K230 mutation release
manifest.  A recovery signature covers a domain prefix in addition to the
canonical JSON bytes, so neither a release signature nor another signed JSON
record can be substituted.  The production trust anchor is fail-closed until
an independently custodied recovery key is provisioned in reviewed source.

The verifier is local-only.  It parses and hashes held bytes, but never opens a
USB device.  Device fingerprint comparison remains a later, read-only
pre-erase check because the NAND observation cannot exist before USB contact.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from types import CodeType, ModuleType
from typing import Mapping, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.kdimg import KdImage, KdimgError


K230_FACTORY_RECOVERY_SCHEMA = "dcent.k230.factory-recovery-authorization.v1"
K230_FACTORY_RECOVERY_PURPOSE = "authorize-exact-nano3-stock-factory-recovery"
K230_FACTORY_RECOVERY_AUTHORIZATION_CLASS = "factory-recovery-only"
K230_FACTORY_RECOVERY_SIGNATURE_ALGORITHM = "ed25519"
K230_FACTORY_RECOVERY_SIGNATURE_DOMAIN = (
    b"DCENT-K230-FACTORY-RECOVERY-AUTHORIZATION-V1\x00"
)
K230_FACTORY_RECOVERY_TRUST_ANCHOR = (
    "pinned-dcentral-k230-factory-recovery-key-v1"
)

# A recovery key is deliberately not inherited from the release or safety
# authority.  Empty means no operator authorization can currently pass.
K230_FACTORY_RECOVERY_PUBLIC_KEY_HEX = ""
K230_FACTORY_RECOVERY_OPERATOR_ACK_SCHEMA = (
    "dcent.k230.factory-recovery-operator-acknowledgement.v1"
)
K230_FACTORY_RECOVERY_OPERATOR_ACK_PURPOSE = (
    "operator-consent-for-exact-nano3-stock-factory-recovery"
)
K230_FACTORY_RECOVERY_OPERATOR_SIGNATURE_DOMAIN = (
    b"DCENT-K230-FACTORY-RECOVERY-OPERATOR-ACKNOWLEDGEMENT-V1\x00"
)
K230_FACTORY_RECOVERY_OPERATOR_TRUST_ANCHOR = (
    "pinned-operator-factory-recovery-key-v1"
)
K230_FACTORY_RECOVERY_OPERATOR_PUBLIC_KEY_HEX = ""

K230_FACTORY_RECOVERY_MANIFEST_NAME = "factory-recovery-authorization.json"
K230_FACTORY_RECOVERY_SIGNATURE_NAME = "factory-recovery-authorization.sig"
K230_FACTORY_RECOVERY_OPERATOR_ACK_NAME = "factory-recovery-operator-ack.json"
K230_FACTORY_RECOVERY_OPERATOR_SIGNATURE_NAME = (
    "factory-recovery-operator-ack.sig"
)
K230_FACTORY_RECOVERY_MAX_MANIFEST_BYTES = 64 * 1024
K230_FACTORY_RECOVERY_SIGNATURE_BYTES = 64
K230_FACTORY_RECOVERY_MAX_VALIDITY_SECONDS = 30 * 60
K230_FACTORY_RECOVERY_MIN_REMAINING_BEFORE_USB_SECONDS = 5 * 60

NANO3_FACTORY_RECOVERY_MODEL = "nano3"
NANO3_FACTORY_RECOVERY_MODEL_PROFILE = (
    "nano3-kdimg-release-r1-recovery-master"
)
NANO3_FACTORY_RECOVERY_FINGERPRINT_PROFILE = "nano3-r1-stock-chain"
NANO3_FACTORY_RECOVERY_DONOR_REVISION = "heater-nano3-master-b99a2358"
NANO3_FACTORY_RECOVERY_DONOR_SHA256 = (
    "b99a2358592224b07b4ef9428181715d0dd8ed15585044a94d01e8c78fb830be"
)
NANO3_FACTORY_RECOVERY_ARTIFACT_ID = (
    "historical-live-proven-stock-restore-2026-08-21"
)
NANO3_FACTORY_RECOVERY_ARTIFACT_SHA256 = (
    "8267651a8ebf5c63853a24dbd7bab639a732c9cef8a7a7da96348d9791aab9cc"
)
NANO3_FACTORY_RECOVERY_ARTIFACT_SIZE = 55_660_970
NANO3_FACTORY_RECOVERY_CAPACITY = 0x08000000
NANO3_FACTORY_RECOVERY_BLOCK_SIZE = 0x00000800
NANO3_FACTORY_RECOVERY_ERASE_SIZE = 0x00020000
NANO3_FACTORY_RECOVERY_SYSTEM_OFFSET = 0x00000000
NANO3_FACTORY_RECOVERY_SYSTEM_END = 0x06400000
NANO3_FACTORY_RECOVERY_DATA_OFFSET = 0x06400000
NANO3_FACTORY_RECOVERY_DATA_END = 0x08000000
NANO3_FACTORY_RECOVERY_FINGERPRINT_SHA256 = (
    "5e3689b898baeee8db865eabf40148465dead75b8216027b41281bb0686af66b"
)
NANO3_FACTORY_RECOVERY_EXECUTION_PROFILE = "nano3-factory-recovery-r1"


@dataclass(frozen=True)
class K230FactoryRecoverySlot:
    name: str
    offset: int
    size: int
    erase_size: int


NANO3_FACTORY_RECOVERY_SLOTS: Tuple[K230FactoryRecoverySlot, ...] = (
    K230FactoryRecoverySlot("spl_1", 0x00000000, 0x00080000, 0),
    K230FactoryRecoverySlot("spl_2", 0x00080000, 0x00080000, 0),
    K230FactoryRecoverySlot("uboot_1", 0x00100000, 0x00100000, 0),
    K230FactoryRecoverySlot("uboot_2", 0x00200000, 0x00100000, 0),
    K230FactoryRecoverySlot("uboot_env_1", 0x00300000, 0x00080000, 0),
    K230FactoryRecoverySlot("uboot_env_2", 0x00380000, 0x00080000, 0),
    K230FactoryRecoverySlot("linux_1", 0x00400000, 0x00800000, 0),
    K230FactoryRecoverySlot("linux_2", 0x00C00000, 0x00800000, 0),
    K230FactoryRecoverySlot("rootfs_1", 0x01400000, 0x01800000, 0x00020000),
    K230FactoryRecoverySlot("rootfs_2", 0x02C00000, 0x01800000, 0x00020000),
    K230FactoryRecoverySlot("app_1", 0x04400000, 0x01000000, 0x00020000),
    K230FactoryRecoverySlot("app_2", 0x05400000, 0x01000000, 0x00020000),
)


class K230FactoryRecoveryError(RuntimeError):
    """Recovery authorization failed closed before USB contact."""


@dataclass(frozen=True)
class K230FactoryRecoveryVerification:
    manifest_sha256: str
    signature_sha256: str
    artifact_sha256: str
    artifact_size_bytes: int
    authorization_id: str
    operation_nonce: str
    issued_at_utc: int
    expires_at_utc: int
    verification_time_utc: int
    key_id: str
    operator_id: str
    operator_key_id: str
    operator_ack_sha256: str
    operator_signature_sha256: str
    unit_asset_id: str
    hardware_revision: str
    fingerprint_sha256: str
    flasher_version: str
    flasher_sha256: str
    flasher_size_bytes: int
    flasher_components: Tuple[dict, ...]
    loader_sha256: str
    manifest_bytes: bytes
    signature: bytes
    operator_ack_bytes: bytes
    operator_signature: bytes
    signature_verified: bool = True
    operator_signature_verified: bool = True
    recovery_rail_admission: bool = True
    operator_authorization: bool = True
    authorizes_factory_recovery: bool = True
    authorizes_mutation_release: bool = False
    device_contact: str = "none"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _code_fact(value: object) -> object:
    """Return a path/line-independent fact for one executing code object."""

    if isinstance(value, CodeType):
        return {
            "code": value.co_code.hex(),
            "consts": [_code_fact(item) for item in value.co_consts],
            "names": list(value.co_names),
            "varnames": list(value.co_varnames),
            "freevars": list(value.co_freevars),
            "cellvars": list(value.co_cellvars),
            "argcount": value.co_argcount,
            "posonlyargcount": value.co_posonlyargcount,
            "kwonlyargcount": value.co_kwonlyargcount,
            "nlocals": value.co_nlocals,
            "stacksize": value.co_stacksize,
            "flags": value.co_flags,
        }
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return {"bytes_sha256": _sha256(value), "size_bytes": len(value)}
    if isinstance(value, tuple):
        return {"tuple": [_code_fact(item) for item in value]}
    if isinstance(value, frozenset):
        encoded = [_code_fact(item) for item in value]
        return {"frozenset": sorted(encoded, key=lambda item: repr(item))}
    # Function constants should not normally contain live objects. Refusing to
    # serialize their repr avoids memory addresses and machine-local paths.
    return {"type": type(value).__qualname__}


def _runtime_code_sha256(module: ModuleType) -> str:
    facts = []
    for name, value in sorted(vars(module).items()):
        if inspect.isfunction(value) and value.__module__ == module.__name__:
            facts.append({"name": name, "code": _code_fact(value.__code__)})
        elif inspect.isclass(value) and value.__module__ == module.__name__:
            methods = []
            for method_name, method in sorted(vars(value).items()):
                function = method
                if isinstance(method, (staticmethod, classmethod)):
                    function = method.__func__
                if inspect.isfunction(function):
                    methods.append(
                        {"name": method_name, "code": _code_fact(function.__code__)}
                    )
            facts.append({"name": name, "methods": methods})
    canonical = json.dumps(
        facts, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    return _sha256(canonical)


def k230_factory_recovery_component_identity(module: ModuleType) -> dict:
    """Bind both on-disk source and currently executing Python bytecode."""

    source_path = getattr(module, "__file__", None)
    if not isinstance(source_path, str) or not source_path:
        raise K230FactoryRecoveryError(
            "factory-recovery critical module has no regular source identity"
        )
    path = Path(source_path)
    if path.suffix in {".pyc", ".pyo"}:
        source_candidate = Path(str(path)[:-1])
        if source_candidate.is_file():
            path = source_candidate
    if not path.is_file() or path.is_symlink():
        raise K230FactoryRecoveryError(
            "factory-recovery critical module source is absent or aliased"
        )
    try:
        source = path.read_bytes()
    except OSError as exc:
        raise K230FactoryRecoveryError(
            "cannot read factory-recovery critical module source"
        ) from exc
    return {
        "module": module.__name__,
        "source_sha256": _sha256(source),
        "source_size_bytes": len(source),
        "runtime_code_sha256": _runtime_code_sha256(module),
    }


def canonical_k230_factory_recovery_components(
    components: Sequence[Mapping[str, object]],
) -> Tuple[dict, ...]:
    """Validate and order the exact safety-critical runtime component set."""

    materialized = []
    for component in components:
        fact = _require_exact_keys(
            dict(component),
            {"module", "source_sha256", "source_size_bytes", "runtime_code_sha256"},
            "flasher component",
        )
        module_id = _require_identifier(fact["module"], "flasher component module")
        source_sha256 = _require_sha256(
            fact["source_sha256"], "flasher component source_sha256"
        )
        runtime_sha256 = _require_sha256(
            fact["runtime_code_sha256"], "flasher component runtime_code_sha256"
        )
        source_size = fact["source_size_bytes"]
        if (
            not isinstance(source_size, int)
            or isinstance(source_size, bool)
            or source_size <= 0
        ):
            raise K230FactoryRecoveryError(
                "flasher component source_size_bytes must be positive"
            )
        materialized.append(
            {
                "module": module_id,
                "source_sha256": source_sha256,
                "source_size_bytes": source_size,
                "runtime_code_sha256": runtime_sha256,
            }
        )
    materialized.sort(key=lambda item: item["module"])
    names = [item["module"] for item in materialized]
    if len(names) != len(set(names)) or not names:
        raise K230FactoryRecoveryError(
            "flasher component set must be non-empty and unique"
        )
    return tuple(materialized)


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _require_sha256(value: object, label: str) -> str:
    if not _is_sha256(value):
        raise K230FactoryRecoveryError(f"{label} must be lowercase SHA-256 hex")
    return str(value)


def _require_identifier(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 256
        or value != value.strip()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or "/" in value
        or "\\" in value
    ):
        raise K230FactoryRecoveryError(
            f"{label} must be bounded printable path-free ASCII"
        )
    return value


def _require_exact_keys(value: object, expected: set[str], label: str) -> dict:
    if not isinstance(value, dict):
        raise K230FactoryRecoveryError(f"{label} must be an object")
    observed = set(value)
    if observed != expected:
        missing = sorted(expected - observed)
        extra = sorted(observed - expected)
        raise K230FactoryRecoveryError(
            f"{label} keys mismatch (missing={missing}, extra={extra})"
        )
    return value


def canonical_k230_factory_recovery_bytes(manifest: Mapping[str, object]) -> bytes:
    """Return the only admitted byte representation for signed manifests."""

    return (
        json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def k230_factory_recovery_signature_message(manifest_bytes: bytes) -> bytes:
    """Domain-separate recovery authorization from every other signature."""

    return K230_FACTORY_RECOVERY_SIGNATURE_DOMAIN + manifest_bytes


def _key_id(public_key: bytes) -> str:
    return "ed25519-sha256:" + _sha256(public_key)


def _decode_pinned_public_key(
    *,
    public_key_hex: str,
    environment_variables: tuple[str, str],
    authority_label: str,
) -> bytes:
    for variable in environment_variables:
        if os.environ.get(variable):
            raise K230FactoryRecoveryError(
                f"{variable} cannot replace the compiled {authority_label} key"
            )
    if not public_key_hex:
        raise K230FactoryRecoveryError(
            f"dedicated production {authority_label} authority is not provisioned"
        )
    try:
        public_key = bytes.fromhex(public_key_hex)
    except ValueError as exc:
        raise K230FactoryRecoveryError(
            f"compiled {authority_label} public-key pin is malformed"
        ) from exc
    if len(public_key) != 32:
        raise K230FactoryRecoveryError(
            f"compiled {authority_label} public-key pin is not 32 bytes"
        )
    return public_key


def _pinned_public_key() -> bytes:
    return _decode_pinned_public_key(
        public_key_hex=K230_FACTORY_RECOVERY_PUBLIC_KEY_HEX,
        environment_variables=(
            "DCENT_FACTORY_RECOVERY_PUBKEY_HEX",
            "DCENT_FACTORY_RECOVERY_PUBKEY_FILE",
        ),
        authority_label="K230 factory-recovery engineering",
    )


def _pinned_operator_public_key() -> bytes:
    return _decode_pinned_public_key(
        public_key_hex=K230_FACTORY_RECOVERY_OPERATOR_PUBLIC_KEY_HEX,
        environment_variables=(
            "DCENT_FACTORY_RECOVERY_OPERATOR_PUBKEY_HEX",
            "DCENT_FACTORY_RECOVERY_OPERATOR_PUBKEY_FILE",
        ),
        authority_label="K230 factory-recovery operator",
    )


def _read_authorization_bundle(
    bundle_root: str | Path,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Read an exact four-file bundle and reject aliases or extra siblings."""

    root = Path(bundle_root)
    if not root.is_dir() or root.is_symlink():
        raise K230FactoryRecoveryError(
            "factory-recovery authorization bundle is not a regular directory"
        )
    try:
        entries = list(root.iterdir())
    except OSError as exc:
        raise K230FactoryRecoveryError(
            "cannot enumerate factory-recovery authorization bundle"
        ) from exc
    expected_names = {
        K230_FACTORY_RECOVERY_MANIFEST_NAME,
        K230_FACTORY_RECOVERY_SIGNATURE_NAME,
        K230_FACTORY_RECOVERY_OPERATOR_ACK_NAME,
        K230_FACTORY_RECOVERY_OPERATOR_SIGNATURE_NAME,
    }
    observed_names = {entry.name for entry in entries}
    if observed_names != expected_names or any(
        not entry.is_file() or entry.is_symlink() for entry in entries
    ):
        raise K230FactoryRecoveryError(
            "factory-recovery authorization bundle must contain exactly the "
            "canonical recovery manifest/signature and independent operator "
            "acknowledgement/signature with no siblings"
        )

    def read_exact(name: str, maximum: int, label: str) -> bytes:
        try:
            with (root / name).open("rb") as stream:
                data = stream.read(maximum + 1)
        except OSError as exc:
            raise K230FactoryRecoveryError(f"cannot read {label}") from exc
        if not data or len(data) > maximum:
            raise K230FactoryRecoveryError(
                f"{label} size is outside the admitted bound"
            )
        return data

    manifest_bytes = read_exact(
        K230_FACTORY_RECOVERY_MANIFEST_NAME,
        K230_FACTORY_RECOVERY_MAX_MANIFEST_BYTES,
        "factory-recovery authorization manifest",
    )
    signature = read_exact(
        K230_FACTORY_RECOVERY_SIGNATURE_NAME,
        K230_FACTORY_RECOVERY_SIGNATURE_BYTES,
        "factory-recovery authorization signature",
    )
    if len(signature) != K230_FACTORY_RECOVERY_SIGNATURE_BYTES:
        raise K230FactoryRecoveryError(
            "factory-recovery authorization signature must be exactly 64 raw bytes"
        )
    operator_ack_bytes = read_exact(
        K230_FACTORY_RECOVERY_OPERATOR_ACK_NAME,
        K230_FACTORY_RECOVERY_MAX_MANIFEST_BYTES,
        "factory-recovery operator acknowledgement",
    )
    operator_signature = read_exact(
        K230_FACTORY_RECOVERY_OPERATOR_SIGNATURE_NAME,
        K230_FACTORY_RECOVERY_SIGNATURE_BYTES,
        "factory-recovery operator acknowledgement signature",
    )
    if len(operator_signature) != K230_FACTORY_RECOVERY_SIGNATURE_BYTES:
        raise K230FactoryRecoveryError(
            "factory-recovery operator signature must be exactly 64 raw bytes"
        )
    return manifest_bytes, signature, operator_ack_bytes, operator_signature


def _artifact_geometry(image: KdImage) -> tuple[K230FactoryRecoverySlot, ...]:
    return tuple(
        K230FactoryRecoverySlot(
            part.name,
            part.nand_offset,
            part.part_size,
            part.erase_size,
        )
        for part in image.partitions
        if part.content_size > 0
    )


def validate_nano3_factory_recovery_artifact(artifact_bytes: bytes) -> KdImage:
    """Admit only the held historical Nano 3 stock-restore container."""

    if len(artifact_bytes) != NANO3_FACTORY_RECOVERY_ARTIFACT_SIZE:
        raise K230FactoryRecoveryError("factory-recovery artifact size mismatch")
    if _sha256(artifact_bytes) != NANO3_FACTORY_RECOVERY_ARTIFACT_SHA256:
        raise K230FactoryRecoveryError("factory-recovery artifact SHA-256 mismatch")
    try:
        image = KdImage(artifact_bytes)
        image.verify_all()
    except KdimgError as exc:
        raise K230FactoryRecoveryError(
            "factory-recovery artifact KDIMG verification failed"
        ) from exc
    if _artifact_geometry(image) != NANO3_FACTORY_RECOVERY_SLOTS:
        raise K230FactoryRecoveryError(
            "factory-recovery artifact does not contain the exact 12-slot geometry"
        )
    if image.last_nand_end != NANO3_FACTORY_RECOVERY_SYSTEM_END:
        raise K230FactoryRecoveryError(
            "factory-recovery artifact crosses the preserved-data boundary"
        )
    return image


def build_k230_factory_recovery_authorization(
    *,
    authorization_id: str,
    operation_nonce: str,
    issued_at_utc: int,
    expires_at_utc: int,
    unit_asset_id: str,
    hardware_revision: str,
    flasher_version: str,
    flasher_sha256: str,
    flasher_size_bytes: int,
    flasher_components: Sequence[Mapping[str, object]],
    loader_sha256: str,
    signer_key_id: str,
) -> bytes:
    """Build canonical unsigned bytes for an offline recovery-key ceremony."""

    slots = [
        {
            "name": slot.name,
            "offset": slot.offset,
            "size_bytes": slot.size,
            "erase_size": slot.erase_size,
        }
        for slot in NANO3_FACTORY_RECOVERY_SLOTS
    ]
    manifest = {
        "schema": K230_FACTORY_RECOVERY_SCHEMA,
        "purpose": K230_FACTORY_RECOVERY_PURPOSE,
        "authorization_class": K230_FACTORY_RECOVERY_AUTHORIZATION_CLASS,
        "signature": {
            "algorithm": K230_FACTORY_RECOVERY_SIGNATURE_ALGORITHM,
            "domain": K230_FACTORY_RECOVERY_SIGNATURE_DOMAIN[:-1].decode("ascii"),
            "trust_anchor": K230_FACTORY_RECOVERY_TRUST_ANCHOR,
            "key_id": _require_identifier(signer_key_id, "signer_key_id"),
        },
        "authorization": {
            "authorization_id": _require_identifier(
                authorization_id, "authorization_id"
            ),
            "operation_nonce": _require_sha256(operation_nonce, "operation_nonce"),
            "issued_at_utc": issued_at_utc,
            "expires_at_utc": expires_at_utc,
            "one_shot": True,
            "attended": True,
            "recovery_rail_admission": True,
            "replay_enforcement": "same-host-atomic-ledger-before-usb",
        },
        "target": {
            "model": NANO3_FACTORY_RECOVERY_MODEL,
            "model_profile_revision": NANO3_FACTORY_RECOVERY_MODEL_PROFILE,
            "unit_asset_id": _require_identifier(unit_asset_id, "unit_asset_id"),
            "hardware_revision": _require_identifier(
                hardware_revision, "hardware_revision"
            ),
            "fingerprint_profile_revision": (
                NANO3_FACTORY_RECOVERY_FINGERPRINT_PROFILE
            ),
            "fingerprint_revision": NANO3_FACTORY_RECOVERY_DONOR_REVISION,
            "expected_fingerprint_sha256": (
                NANO3_FACTORY_RECOVERY_FINGERPRINT_SHA256
            ),
            "capacity_bytes": NANO3_FACTORY_RECOVERY_CAPACITY,
            "block_size": NANO3_FACTORY_RECOVERY_BLOCK_SIZE,
            "erase_size": NANO3_FACTORY_RECOVERY_ERASE_SIZE,
        },
        "artifact": {
            "artifact_id": NANO3_FACTORY_RECOVERY_ARTIFACT_ID,
            "sha256": NANO3_FACTORY_RECOVERY_ARTIFACT_SHA256,
            "size_bytes": NANO3_FACTORY_RECOVERY_ARTIFACT_SIZE,
            "donor_revision": NANO3_FACTORY_RECOVERY_DONOR_REVISION,
            "donor_sha256": NANO3_FACTORY_RECOVERY_DONOR_SHA256,
            "partition_count": len(NANO3_FACTORY_RECOVERY_SLOTS),
        },
        "geometry": {
            "slots": slots,
            "system_interval": {
                "offset": NANO3_FACTORY_RECOVERY_SYSTEM_OFFSET,
                "end": NANO3_FACTORY_RECOVERY_SYSTEM_END,
            },
            "persistent_data_interval": {
                "offset": NANO3_FACTORY_RECOVERY_DATA_OFFSET,
                "end": NANO3_FACTORY_RECOVERY_DATA_END,
            },
        },
        "data_policy": {
            "policy": "preserve",
            "required_cli_flag": "--no-data-erase",
            "erase_data": False,
            "factory_reset": False,
            "persistent_data_payload_included": False,
            "persistent_data_erase_or_write_forbidden": True,
        },
        "flasher": {
            "implementation": "dcent_toolbox.cli.commands.flash",
            "version": _require_identifier(flasher_version, "flasher_version"),
            "sha256": _require_sha256(flasher_sha256, "flasher_sha256"),
            "size_bytes": flasher_size_bytes,
            "components": list(
                canonical_k230_factory_recovery_components(flasher_components)
            ),
            "execution_profile": NANO3_FACTORY_RECOVERY_EXECUTION_PROFILE,
            "trusted_loader_sha256": _require_sha256(
                loader_sha256, "loader_sha256"
            ),
            "transport": "kburn-usb-29f1:0230-bootrom-only",
        },
        "scope": {
            "factory_recovery_authorized": True,
            "mutation_release_authorized": False,
            "firmware_release_authorized": False,
            "persistent_data_reset_authorized": False,
        },
    }
    return canonical_k230_factory_recovery_bytes(manifest)


def canonical_k230_factory_recovery_operator_ack_bytes(
    acknowledgement: Mapping[str, object],
) -> bytes:
    return canonical_k230_factory_recovery_bytes(acknowledgement)


def k230_factory_recovery_operator_signature_message(
    acknowledgement_bytes: bytes,
) -> bytes:
    return K230_FACTORY_RECOVERY_OPERATOR_SIGNATURE_DOMAIN + acknowledgement_bytes


def build_k230_factory_recovery_operator_acknowledgement(
    *,
    manifest_bytes: bytes,
    operator_id: str,
    operator_signer_key_id: str,
) -> bytes:
    """Build a separate exact-session operator consent record for signing."""

    try:
        manifest = json.loads(manifest_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise K230FactoryRecoveryError(
            "cannot build operator acknowledgement from invalid manifest"
        ) from exc
    if canonical_k230_factory_recovery_bytes(manifest) != manifest_bytes:
        raise K230FactoryRecoveryError(
            "cannot build operator acknowledgement from noncanonical manifest"
        )
    authorization = manifest.get("authorization")
    target = manifest.get("target")
    artifact = manifest.get("artifact")
    geometry = manifest.get("geometry")
    data_policy = manifest.get("data_policy")
    if not all(
        isinstance(value, dict)
        for value in (authorization, target, artifact, geometry, data_policy)
    ):
        raise K230FactoryRecoveryError(
            "cannot build operator acknowledgement from incomplete manifest"
        )
    geometry_sha256 = _sha256(
        canonical_k230_factory_recovery_bytes(geometry)
    )
    data_policy_sha256 = _sha256(
        canonical_k230_factory_recovery_bytes(data_policy)
    )
    acknowledgement = {
        "schema": K230_FACTORY_RECOVERY_OPERATOR_ACK_SCHEMA,
        "purpose": K230_FACTORY_RECOVERY_OPERATOR_ACK_PURPOSE,
        "signature": {
            "algorithm": K230_FACTORY_RECOVERY_SIGNATURE_ALGORITHM,
            "domain": (
                K230_FACTORY_RECOVERY_OPERATOR_SIGNATURE_DOMAIN[:-1].decode("ascii")
            ),
            "trust_anchor": K230_FACTORY_RECOVERY_OPERATOR_TRUST_ANCHOR,
            "key_id": _require_identifier(
                operator_signer_key_id, "operator_signer_key_id"
            ),
        },
        "operator": {
            "operator_id": _require_identifier(operator_id, "operator_id"),
            "attended": True,
            "exact_action_acknowledged": True,
            "one_shot_acknowledged": True,
        },
        "authorization_binding": {
            "manifest_sha256": _sha256(manifest_bytes),
            "authorization_id": authorization.get("authorization_id"),
            "operation_nonce": authorization.get("operation_nonce"),
            "issued_at_utc": authorization.get("issued_at_utc"),
            "expires_at_utc": authorization.get("expires_at_utc"),
        },
        "target": {
            "model": target.get("model"),
            "unit_asset_id": target.get("unit_asset_id"),
            "hardware_revision": target.get("hardware_revision"),
            "expected_fingerprint_sha256": target.get(
                "expected_fingerprint_sha256"
            ),
        },
        "action": {
            "operation": "write-exact-stock-system-slots-and-reboot",
            "artifact_sha256": artifact.get("sha256"),
            "artifact_size_bytes": artifact.get("size_bytes"),
            "partition_count": artifact.get("partition_count"),
            "geometry_sha256": geometry_sha256,
            "data_policy_sha256": data_policy_sha256,
            "required_cli_flag": "--no-data-erase",
            "persistent_data_reset_authorized": False,
            "mutation_release_authorized": False,
        },
    }
    return canonical_k230_factory_recovery_operator_ack_bytes(acknowledgement)


def _parse_and_verify_manifest(
    *,
    manifest_bytes: bytes,
    signature: bytes,
    operator_ack_bytes: bytes,
    operator_signature: bytes,
    artifact_bytes: bytes,
    model: str,
    no_data_erase: bool,
    erase_data: bool,
    unit_asset_id: str,
    operator_id: str,
    expected_fingerprint_sha256: str,
    flasher_version: str,
    flasher_sha256: str,
    flasher_size_bytes: int,
    flasher_components: Sequence[Mapping[str, object]],
    loader_sha256: str,
    verification_time_utc: int,
) -> K230FactoryRecoveryVerification:
    try:
        root = json.loads(manifest_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise K230FactoryRecoveryError(
            "factory-recovery authorization manifest is not canonical ASCII JSON"
        ) from exc
    if canonical_k230_factory_recovery_bytes(root) != manifest_bytes:
        raise K230FactoryRecoveryError(
            "factory-recovery authorization manifest is not canonical"
        )
    root = _require_exact_keys(
        root,
        {
            "schema",
            "purpose",
            "authorization_class",
            "signature",
            "authorization",
            "target",
            "artifact",
            "geometry",
            "data_policy",
            "flasher",
            "scope",
        },
        "manifest",
    )
    if root["schema"] != K230_FACTORY_RECOVERY_SCHEMA:
        raise K230FactoryRecoveryError(
            "cross-purpose manifest rejected: factory-recovery schema required"
        )
    if root["purpose"] != K230_FACTORY_RECOVERY_PURPOSE:
        raise K230FactoryRecoveryError("factory-recovery purpose mismatch")
    if root["authorization_class"] != K230_FACTORY_RECOVERY_AUTHORIZATION_CLASS:
        raise K230FactoryRecoveryError("factory-recovery authorization class mismatch")

    signature_fact = _require_exact_keys(
        root["signature"],
        {"algorithm", "domain", "trust_anchor", "key_id"},
        "signature",
    )
    public_key = _pinned_public_key()
    expected_key_id = _key_id(public_key)
    expected_domain = K230_FACTORY_RECOVERY_SIGNATURE_DOMAIN[:-1].decode("ascii")
    if signature_fact != {
        "algorithm": K230_FACTORY_RECOVERY_SIGNATURE_ALGORITHM,
        "domain": expected_domain,
        "trust_anchor": K230_FACTORY_RECOVERY_TRUST_ANCHOR,
        "key_id": expected_key_id,
    }:
        raise K230FactoryRecoveryError(
            "factory-recovery signature identity/domain mismatch"
        )
    if len(signature) != K230_FACTORY_RECOVERY_SIGNATURE_BYTES:
        raise K230FactoryRecoveryError(
            "factory-recovery authorization signature must be exactly 64 raw bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature,
            k230_factory_recovery_signature_message(manifest_bytes),
        )
    except (InvalidSignature, ValueError) as exc:
        raise K230FactoryRecoveryError(
            "factory-recovery authorization signature is invalid"
        ) from exc

    authorization = _require_exact_keys(
        root["authorization"],
        {
            "authorization_id",
            "operation_nonce",
            "issued_at_utc",
            "expires_at_utc",
            "one_shot",
            "attended",
            "recovery_rail_admission",
            "replay_enforcement",
        },
        "authorization",
    )
    authorization_id = _require_identifier(
        authorization["authorization_id"], "authorization_id"
    )
    operation_nonce = _require_sha256(
        authorization["operation_nonce"], "operation_nonce"
    )
    issued_at_utc = authorization["issued_at_utc"]
    expires_at_utc = authorization["expires_at_utc"]
    if (
        not isinstance(issued_at_utc, int)
        or isinstance(issued_at_utc, bool)
        or not isinstance(expires_at_utc, int)
        or isinstance(expires_at_utc, bool)
        or issued_at_utc <= 0
        or expires_at_utc <= issued_at_utc
        or expires_at_utc - issued_at_utc
        > K230_FACTORY_RECOVERY_MAX_VALIDITY_SECONDS
    ):
        raise K230FactoryRecoveryError(
            "factory-recovery authorization validity window is invalid"
        )
    if verification_time_utc < issued_at_utc:
        raise K230FactoryRecoveryError("factory-recovery authorization is not yet valid")
    if verification_time_utc >= expires_at_utc:
        raise K230FactoryRecoveryError("factory-recovery authorization has expired")
    if (
        authorization["one_shot"] is not True
        or authorization["attended"] is not True
        or authorization["recovery_rail_admission"] is not True
        or authorization["replay_enforcement"]
        != "same-host-atomic-ledger-before-usb"
    ):
        raise K230FactoryRecoveryError(
            "factory-recovery engineering authorization must be attended, "
            "one-shot, rail-admitted, and consumed before USB"
        )

    target = _require_exact_keys(
        root["target"],
        {
            "model",
            "model_profile_revision",
            "unit_asset_id",
            "hardware_revision",
            "fingerprint_profile_revision",
            "fingerprint_revision",
            "expected_fingerprint_sha256",
            "capacity_bytes",
            "block_size",
            "erase_size",
        },
        "target",
    )
    signed_unit = _require_identifier(target["unit_asset_id"], "unit_asset_id")
    hardware_revision = _require_identifier(
        target["hardware_revision"], "hardware_revision"
    )
    signed_fingerprint = _require_sha256(
        target["expected_fingerprint_sha256"], "expected_fingerprint_sha256"
    )
    expected_target = {
        "model": NANO3_FACTORY_RECOVERY_MODEL,
        "model_profile_revision": NANO3_FACTORY_RECOVERY_MODEL_PROFILE,
        "unit_asset_id": signed_unit,
        "hardware_revision": hardware_revision,
        "fingerprint_profile_revision": NANO3_FACTORY_RECOVERY_FINGERPRINT_PROFILE,
        "fingerprint_revision": NANO3_FACTORY_RECOVERY_DONOR_REVISION,
        "expected_fingerprint_sha256": NANO3_FACTORY_RECOVERY_FINGERPRINT_SHA256,
        "capacity_bytes": NANO3_FACTORY_RECOVERY_CAPACITY,
        "block_size": NANO3_FACTORY_RECOVERY_BLOCK_SIZE,
        "erase_size": NANO3_FACTORY_RECOVERY_ERASE_SIZE,
    }
    if target != expected_target:
        raise K230FactoryRecoveryError("factory-recovery target/fingerprint mismatch")
    if model != NANO3_FACTORY_RECOVERY_MODEL:
        raise K230FactoryRecoveryError("factory-recovery CLI model mismatch")
    if unit_asset_id != signed_unit:
        raise K230FactoryRecoveryError("factory-recovery exact unit mismatch")
    if expected_fingerprint_sha256 != signed_fingerprint:
        raise K230FactoryRecoveryError(
            "factory-recovery expected unit fingerprint mismatch"
        )

    artifact = _require_exact_keys(
        root["artifact"],
        {
            "artifact_id",
            "sha256",
            "size_bytes",
            "donor_revision",
            "donor_sha256",
            "partition_count",
        },
        "artifact",
    )
    if artifact != {
        "artifact_id": NANO3_FACTORY_RECOVERY_ARTIFACT_ID,
        "sha256": NANO3_FACTORY_RECOVERY_ARTIFACT_SHA256,
        "size_bytes": NANO3_FACTORY_RECOVERY_ARTIFACT_SIZE,
        "donor_revision": NANO3_FACTORY_RECOVERY_DONOR_REVISION,
        "donor_sha256": NANO3_FACTORY_RECOVERY_DONOR_SHA256,
        "partition_count": len(NANO3_FACTORY_RECOVERY_SLOTS),
    }:
        raise K230FactoryRecoveryError("factory-recovery artifact identity mismatch")
    validate_nano3_factory_recovery_artifact(artifact_bytes)

    geometry = _require_exact_keys(
        root["geometry"],
        {"slots", "system_interval", "persistent_data_interval"},
        "geometry",
    )
    expected_geometry = {
        "slots": [
            {
                "name": slot.name,
                "offset": slot.offset,
                "size_bytes": slot.size,
                "erase_size": slot.erase_size,
            }
            for slot in NANO3_FACTORY_RECOVERY_SLOTS
        ],
        "system_interval": {
            "offset": NANO3_FACTORY_RECOVERY_SYSTEM_OFFSET,
            "end": NANO3_FACTORY_RECOVERY_SYSTEM_END,
        },
        "persistent_data_interval": {
            "offset": NANO3_FACTORY_RECOVERY_DATA_OFFSET,
            "end": NANO3_FACTORY_RECOVERY_DATA_END,
        },
    }
    if geometry != expected_geometry:
        raise K230FactoryRecoveryError("factory-recovery 12-slot geometry mismatch")

    data_policy = _require_exact_keys(
        root["data_policy"],
        {
            "policy",
            "required_cli_flag",
            "erase_data",
            "factory_reset",
            "persistent_data_payload_included",
            "persistent_data_erase_or_write_forbidden",
        },
        "data_policy",
    )
    if data_policy != {
        "policy": "preserve",
        "required_cli_flag": "--no-data-erase",
        "erase_data": False,
        "factory_reset": False,
        "persistent_data_payload_included": False,
        "persistent_data_erase_or_write_forbidden": True,
    }:
        raise K230FactoryRecoveryError("factory-recovery data policy mismatch")
    if erase_data or no_data_erase is not True:
        raise K230FactoryRecoveryError(
            "factory recovery requires explicit --no-data-erase and forbids --erase-data"
        )

    flasher = _require_exact_keys(
        root["flasher"],
        {
            "implementation",
            "version",
            "sha256",
            "size_bytes",
            "components",
            "execution_profile",
            "trusted_loader_sha256",
            "transport",
        },
        "flasher",
    )
    expected_flasher = {
        "implementation": "dcent_toolbox.cli.commands.flash",
        "version": flasher_version,
        "sha256": flasher_sha256,
        "size_bytes": flasher_size_bytes,
        "components": list(
            canonical_k230_factory_recovery_components(flasher_components)
        ),
        "execution_profile": NANO3_FACTORY_RECOVERY_EXECUTION_PROFILE,
        "trusted_loader_sha256": loader_sha256,
        "transport": "kburn-usb-29f1:0230-bootrom-only",
    }
    if flasher != expected_flasher:
        raise K230FactoryRecoveryError("factory-recovery flasher/version mismatch")
    scope = _require_exact_keys(
        root["scope"],
        {
            "factory_recovery_authorized",
            "mutation_release_authorized",
            "firmware_release_authorized",
            "persistent_data_reset_authorized",
        },
        "scope",
    )
    if scope != {
        "factory_recovery_authorized": True,
        "mutation_release_authorized": False,
        "firmware_release_authorized": False,
        "persistent_data_reset_authorized": False,
    }:
        raise K230FactoryRecoveryError("factory-recovery scope mismatch")

    try:
        observed_operator_ack = json.loads(operator_ack_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise K230FactoryRecoveryError(
            "factory-recovery operator acknowledgement is not canonical ASCII JSON"
        ) from exc
    if (
        canonical_k230_factory_recovery_operator_ack_bytes(observed_operator_ack)
        != operator_ack_bytes
    ):
        raise K230FactoryRecoveryError(
            "factory-recovery operator acknowledgement is not canonical"
        )
    operator_public_key = _pinned_operator_public_key()
    if operator_public_key == public_key:
        raise K230FactoryRecoveryError(
            "factory-recovery engineering and operator authorities must be distinct"
        )
    operator_key_id = _key_id(operator_public_key)
    expected_operator_ack = build_k230_factory_recovery_operator_acknowledgement(
        manifest_bytes=manifest_bytes,
        operator_id=operator_id,
        operator_signer_key_id=operator_key_id,
    )
    if operator_ack_bytes != expected_operator_ack:
        raise K230FactoryRecoveryError(
            "factory-recovery operator acknowledgement binding mismatch"
        )
    if len(operator_signature) != K230_FACTORY_RECOVERY_SIGNATURE_BYTES:
        raise K230FactoryRecoveryError(
            "factory-recovery operator signature must be exactly 64 raw bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(operator_public_key).verify(
            operator_signature,
            k230_factory_recovery_operator_signature_message(operator_ack_bytes),
        )
    except (InvalidSignature, ValueError) as exc:
        raise K230FactoryRecoveryError(
            "factory-recovery operator acknowledgement signature is invalid"
        ) from exc

    return K230FactoryRecoveryVerification(
        manifest_sha256=_sha256(manifest_bytes),
        signature_sha256=_sha256(signature),
        artifact_sha256=_sha256(artifact_bytes),
        artifact_size_bytes=len(artifact_bytes),
        authorization_id=authorization_id,
        operation_nonce=operation_nonce,
        issued_at_utc=issued_at_utc,
        expires_at_utc=expires_at_utc,
        verification_time_utc=verification_time_utc,
        key_id=expected_key_id,
        operator_id=operator_id,
        operator_key_id=operator_key_id,
        operator_ack_sha256=_sha256(operator_ack_bytes),
        operator_signature_sha256=_sha256(operator_signature),
        unit_asset_id=signed_unit,
        hardware_revision=hardware_revision,
        fingerprint_sha256=signed_fingerprint,
        flasher_version=flasher_version,
        flasher_sha256=flasher_sha256,
        flasher_size_bytes=flasher_size_bytes,
        flasher_components=tuple(expected_flasher["components"]),
        loader_sha256=loader_sha256,
        manifest_bytes=manifest_bytes,
        signature=signature,
        operator_ack_bytes=operator_ack_bytes,
        operator_signature=operator_signature,
    )


def verify_k230_factory_recovery_bundle(
    *,
    artifact_bytes: bytes,
    bundle_root: str | Path,
    model: str,
    no_data_erase: bool,
    erase_data: bool,
    unit_asset_id: str,
    operator_id: str,
    expected_fingerprint_sha256: str,
    flasher_version: str,
    flasher_sha256: str,
    flasher_size_bytes: int,
    flasher_components: Sequence[Mapping[str, object]],
    loader_sha256: str,
    verification_time_utc: int | None = None,
) -> K230FactoryRecoveryVerification:
    """Verify the exact signed bundle and held recovery bytes without USB."""

    (
        manifest_bytes,
        signature,
        operator_ack_bytes,
        operator_signature,
    ) = _read_authorization_bundle(bundle_root)
    now = int(time.time()) if verification_time_utc is None else verification_time_utc
    if not isinstance(now, int) or isinstance(now, bool) or now <= 0:
        raise K230FactoryRecoveryError("verification_time_utc must be positive")
    return _parse_and_verify_manifest(
        manifest_bytes=manifest_bytes,
        signature=signature,
        operator_ack_bytes=operator_ack_bytes,
        operator_signature=operator_signature,
        artifact_bytes=artifact_bytes,
        model=model,
        no_data_erase=no_data_erase,
        erase_data=erase_data,
        unit_asset_id=unit_asset_id,
        operator_id=operator_id,
        expected_fingerprint_sha256=expected_fingerprint_sha256,
        flasher_version=flasher_version,
        flasher_sha256=flasher_sha256,
        flasher_size_bytes=flasher_size_bytes,
        flasher_components=flasher_components,
        loader_sha256=loader_sha256,
        verification_time_utc=now,
    )


def reverify_k230_factory_recovery_authorization(
    verification: K230FactoryRecoveryVerification,
    *,
    artifact_bytes: bytes,
    model: str,
    no_data_erase: bool,
    erase_data: bool,
    unit_asset_id: str,
    operator_id: str,
    expected_fingerprint_sha256: str,
    verification_time_utc: int | None = None,
) -> K230FactoryRecoveryVerification:
    """Re-check retained signed bytes and expiry without filesystem lookup."""

    now = int(time.time()) if verification_time_utc is None else verification_time_utc
    if now < verification.verification_time_utc:
        raise K230FactoryRecoveryError(
            "factory-recovery verification clock regressed"
        )
    return _parse_and_verify_manifest(
        manifest_bytes=verification.manifest_bytes,
        signature=verification.signature,
        operator_ack_bytes=verification.operator_ack_bytes,
        operator_signature=verification.operator_signature,
        artifact_bytes=artifact_bytes,
        model=model,
        no_data_erase=no_data_erase,
        erase_data=erase_data,
        unit_asset_id=unit_asset_id,
        operator_id=operator_id,
        expected_fingerprint_sha256=expected_fingerprint_sha256,
        flasher_version=verification.flasher_version,
        flasher_sha256=verification.flasher_sha256,
        flasher_size_bytes=verification.flasher_size_bytes,
        flasher_components=verification.flasher_components,
        loader_sha256=verification.loader_sha256,
        verification_time_utc=now,
    )


__all__ = [
    "K230_FACTORY_RECOVERY_AUTHORIZATION_CLASS",
    "K230_FACTORY_RECOVERY_MANIFEST_NAME",
    "K230_FACTORY_RECOVERY_MAX_VALIDITY_SECONDS",
    "K230_FACTORY_RECOVERY_MIN_REMAINING_BEFORE_USB_SECONDS",
    "K230_FACTORY_RECOVERY_PUBLIC_KEY_HEX",
    "K230_FACTORY_RECOVERY_OPERATOR_ACK_NAME",
    "K230_FACTORY_RECOVERY_OPERATOR_ACK_SCHEMA",
    "K230_FACTORY_RECOVERY_OPERATOR_PUBLIC_KEY_HEX",
    "K230_FACTORY_RECOVERY_OPERATOR_SIGNATURE_DOMAIN",
    "K230_FACTORY_RECOVERY_OPERATOR_SIGNATURE_NAME",
    "K230_FACTORY_RECOVERY_PURPOSE",
    "K230_FACTORY_RECOVERY_SCHEMA",
    "K230_FACTORY_RECOVERY_SIGNATURE_DOMAIN",
    "K230_FACTORY_RECOVERY_SIGNATURE_NAME",
    "K230FactoryRecoveryError",
    "K230FactoryRecoveryVerification",
    "NANO3_FACTORY_RECOVERY_ARTIFACT_SHA256",
    "NANO3_FACTORY_RECOVERY_ARTIFACT_SIZE",
    "NANO3_FACTORY_RECOVERY_DATA_END",
    "NANO3_FACTORY_RECOVERY_DATA_OFFSET",
    "NANO3_FACTORY_RECOVERY_EXECUTION_PROFILE",
    "NANO3_FACTORY_RECOVERY_FINGERPRINT_SHA256",
    "NANO3_FACTORY_RECOVERY_SLOTS",
    "NANO3_FACTORY_RECOVERY_SYSTEM_END",
    "build_k230_factory_recovery_authorization",
    "build_k230_factory_recovery_operator_acknowledgement",
    "canonical_k230_factory_recovery_operator_ack_bytes",
    "canonical_k230_factory_recovery_components",
    "canonical_k230_factory_recovery_bytes",
    "k230_factory_recovery_signature_message",
    "k230_factory_recovery_operator_signature_message",
    "k230_factory_recovery_component_identity",
    "reverify_k230_factory_recovery_authorization",
    "validate_nano3_factory_recovery_artifact",
    "verify_k230_factory_recovery_bundle",
]
