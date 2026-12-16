# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Signed, donor-bound release manifests for destructive K230 flashing.

``.kdimg`` authenticates its own table and payload integrity, but it does not
authenticate who produced the image or say which bytes intentionally differ
from a factory recovery image.  This module supplies that missing release
contract as a detached, canonical JSON sidecar.  Schema v5 also binds the
exact executor order and read-back gate plus a separately signed, exact-asset
Nano 3 safety qualification.  An older or offline-only manifest can therefore
never authorize a newly signed destructive release.

The builder is deliberately a release-preparation operation: it needs the
locally held factory donor and rollback KDIMG, hashes the donor without
embedding any donor bytes, mechanically classifies every KDIMG write as
factory-identical or mutated, and proves that the rollback image restores
every mutated slot to the donor bytes.  The verifier needs only the published
image, manifest, detached Ed25519 signature, and rollback KDIMG.  It verifies
the signature against the existing pinned D-Central release key.

No private key is accepted or generated here.  Signing remains an external
release-operator ceremony.  An unsigned manifest is useful for review, but is
explicitly non-release and never authorizes a destructive flash.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, Mapping, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.k230_execution_contract import k230_execution_fact
from dcent_toolbox.core.k230_fingerprint import K230_FINGERPRINT_PROFILES
from dcent_toolbox.core.k230_image_build import NAND_ERASE_BLOCK, image_map_for
from dcent_toolbox.core import k230_nano3s_sdk as _nano3s_sdk
from dcent_toolbox.core.kdimg import KdImage, KdimgError, KdimgPartition, load_kdimg
from dcent_toolbox.core.nano3_production_qualification import (
    MAX_NANO3_QUALIFICATION_RECORD_BYTES,
    NANO3_NATIVE_PRODUCTION_SCOPE,
    NANO3_PROTECTED_COEXISTENCE_SCOPE,
    Nano3ProductionQualificationError,
    Nano3ProductionQualificationVerification,
    verify_nano3_production_qualification,
)
from dcent_toolbox.core.nano3_deployment_permit import (
    NANO3_DEPLOYMENT_PERMIT_MAX_BYTES,
    NANO3_DEPLOYMENT_PERMIT_SIGNATURE_BYTES,
    Nano3DeploymentPermitError,
    Nano3DeploymentPermitSignatureVerification,
    parse_nano3_deployment_permit,
    verify_nano3_deployment_permit_signature,
)
from dcent_toolbox.core.nano3_protected_coexistence_proof import (
    MAX_NANO3_PROTECTED_PROOF_AGE_S,
    MAX_NANO3_PROTECTED_PROOF_BYTES,
    Nano3ProtectedCoexistenceProofError,
    Nano3ProtectedExpectedBindings,
    Nano3ProtectedQualificationEnvelope,
    Nano3ProtectedVerificationWindow,
    verify_nano3_protected_coexistence_proof,
)


K230_RELEASE_MANIFEST_SCHEMA = "dcent.k230.release-manifest.v5"
K230_RELEASE_SIGNATURE_ALGORITHM = "ed25519"
K230_RELEASE_TRUST_ANCHOR = "pinned-dcentral-k230-release-key-v1"
# These are intentionally empty until two independently custodied production
# authorities are provisioned in reviewed code.  The historical shared beta
# key is not a production K230 trust anchor.  Empty pins make every signature
# fail closed while still allowing unsigned review-manifest construction.
K230_RELEASE_PUBLIC_KEY_HEX = ""
K230_RELEASE_KEY_ID = "unprovisioned-dedicated-k230-release-key"
K230_NANO3_SAFETY_PUBLIC_KEY_HEX = ""
K230_NANO3_SAFETY_KEY_ID = "unprovisioned-dedicated-nano3-safety-key"
K230_RELEASE_ENVIRONMENT_OVERRIDE_POLICY = "reject-unless-byte-equal-to-pin"
K230_PRESERVE_DATA_POLICY = "preserve-exact-region-no-erase-no-write"
K230_GENERATION_SEMANTICS = (
    "signed-release-ordering-only-no-on-device-monotonic-counter"
)
K230_GENERATION_COUNTER_BACKEND = "none"
K230_GENERATION_DOWNGRADE_POLICY = "operator-mediated-physical-recovery-only"
K230_RELEASE_PHASE_FIRST_DEPLOYMENT = "safety-permit-required-first-deployment"
K230_RELEASE_PHASE_PRODUCTION = "production"
K230_RELEASE_PHASES = frozenset(
    {K230_RELEASE_PHASE_FIRST_DEPLOYMENT, K230_RELEASE_PHASE_PRODUCTION}
)
K230_FIRST_DEPLOYMENT_PROOF_LEVEL = "safety-permit-required-first-deployment"
K230_PROTECTED_PROOF_MINIMUM_OBSERVATION_SECONDS = 30 * 60
K230_PROTECTED_PROOF_MAXIMUM_OBSERVATION_SECONDS = 24 * 60 * 60
K230_PROMOTION_SCOPE_EXACT_UNIT = "exact-unit"
K230_LIVE_PROOF_SIGNATURE_BYTES = 64
K230_PROOF_LEVELS = frozenset(
    {
        "offline-donor-diff-and-rollback-byte-exact",
        "bench-dcent-boot-observed",
        "bench-stock-hashing-observed",
        "production-soak-and-recovery-observed",
        K230_FIRST_DEPLOYMENT_PROOF_LEVEL,
    }
)
K230_ROLLBACK_PROOF_LEVELS = frozenset(
    {
        "offline-byte-exact-against-pinned-donor",
        "bench-factory-restore-boot-observed",
    }
)

MAX_K230_RELEASE_MANIFEST_BYTES = 256 * 1024
MAX_K230_RELEASE_SIGNATURE_BYTES = 4096
MAX_K230_RELEASE_EVIDENCE_FILES = 32
MAX_K230_RELEASE_EVIDENCE_BYTES = 128 * 1024 * 1024
MAX_K230_SAFETY_PUBLIC_KEY_BYTES = 8 * 1024

# Closed allowlist for the only protected-coexistence image whose two final
# UBIFS slots were mechanically extracted and reviewed.  Adding a successor is
# a code review, not a manifest assertion.  Native production never uses this
# lane.  Full hashes are copied from the clean generation-1 release preflight.
_NANO3_PROTECTED_RUNTIME_PROFILES = {
    "00ae9ee920d0dd383e66cfe14727f062727c9ce3173aa442aebe3d8c16515ae5": {
        "profile_revision": "nano3-protected-coexistence-g1-9e085af4",
        "source_revision": "9e085af44073d71ee4117d91a6439d3167d34260",
        "image_info": "DCENT Nano 3 rootfs-only coexis",
        "board_info": "Canaan k230_heater + non-autostart DCENT userspace",
        "daemon_sha256": "b0aec5d21cff5f9da2db70a096b644e5215bc7cd24457aabd8b03db596f4e6b7",
        "daemon_size_bytes": 1_623_040,
        "semantic_verifier_sha256": "55bae628da4f0b2ca64b13219715581f438733ec419d11398fdeea8b0fa3ceca",
        "stock_btcminer_sha256": "e6c11630a187d677f55178fa1dc7f2f1a52805856c538fae70cfbf0038ca6751",
        "stock_btcminer_process_owner": "root",
        "kernel_release": "5.10.4",
        "rootfs_slot": "rootfs_1",
        "writes": {
            "rootfs_1": {
                "content_size": 19_005_440,
                "payload_sha256": "c92407140cfe41c3b79298d33afac6e1f1ea92a9f9cefd26330f07dcffbd41f5",
                "padded_write_sha256": "d542482da810aa3005253d41d22323381ebb8f725e0fe754dd485236d485c10e",
            },
            "rootfs_2": {
                "content_size": 19_005_440,
                "payload_sha256": "fee730cf090e014d7041c89ceda5c616b0697a892e61c6c390a295ab4fdd7baa",
                "padded_write_sha256": "e9c6d88d6072062ff8eb0e8506582657952f9ddfe75f2892fd24554f0782b03f",
            },
        },
    }
}


class K230ReleaseManifestError(RuntimeError):
    """A K230 release bundle failed closed before device contact."""


@dataclass(frozen=True)
class K230ReleaseSlot:
    """One canonical physical KDIMG slot for a release profile."""

    name: str
    logical_part: str
    offset: int
    size: int
    erase_size: int


@dataclass(frozen=True)
class K230ReleaseProfile:
    """Immutable model, donor, geometry, and installer-admission identity."""

    model: str
    display_name: str
    model_profile_revision: str
    fingerprint_profile_revision: str
    donor_revision: str
    donor_sha256: str
    donor_description: str
    capacity: int
    block_size: int
    erase_size: int
    data_offset: int
    data_size: int
    slots: Tuple[K230ReleaseSlot, ...]


@dataclass(frozen=True)
class K230ReleaseVerification:
    """Opaque success record passed from the local gate to the CLI."""

    model: str
    model_profile_revision: str
    fingerprint_profile_revision: str
    donor_revision: str
    image_sha256: str
    manifest_sha256: str
    rollback_sha256: str
    rollback_path: Path
    rollback_size_bytes: int
    release_generation: int
    mutation_slots: Tuple[str, ...]
    persistent_data_policy: str
    proof_level: str
    release_phase: str
    live_proof_id: Optional[str]
    live_proof_sha256: Optional[str]
    live_proof_signature_sha256: Optional[str]
    live_proof_unit_asset_id: Optional[str]
    promotion_scope: Optional[str]
    predecessor_manifest_sha256: Optional[str]
    predecessor_deployment_permit_sha256: Optional[str]
    promotion_operation_nonce: Optional[str]
    execution_profile: str
    authorization_class: str
    qualification_record_id: str
    qualification_record_sha256: str
    safety_trust_anchor_id: str
    safety_public_key_sha256: str
    safety_public_key: bytes
    safety_verification_time_utc: int
    hardware_revision: str
    fixture_asset_id: str
    charger_asset_id: str
    cable_asset_id: str
    authorizes_device_contact: bool
    signature_verified: bool = True
    safety_signature_verified: bool = True
    device_contact: str = "none"


@dataclass(frozen=True)
class K230BuildProvenance:
    """Exact, operator-supplied identity of one reproducible release build.

    The release builder never infers cleanliness from a mutable worktree and
    never converts a tag such as ``latest`` into provenance.  Release tooling
    must supply the reviewed source revision, exact hashes of both the shell
    builder and KDIMG implementation, and an immutable container digest.
    ``clean_tree=False`` may be recorded for review artifacts, but verification
    deliberately refuses it as production authorization.
    """

    source_revision: str
    clean_tree: bool
    builder_id: str
    builder_sha256: str
    image_tool_id: str
    image_tool_sha256: str
    container_image: str
    container_digest: str


def _slots_from_image_map(model: str) -> Tuple[K230ReleaseSlot, ...]:
    slots = []
    for part in image_map_for(model):
        for index, slot in enumerate(part.slots, start=1):
            name = part.name if len(part.slots) == 1 else f"{part.name}_{index}"
            slots.append(
                K230ReleaseSlot(
                    name=name,
                    logical_part=part.name,
                    offset=slot.offset,
                    size=slot.size,
                    erase_size=NAND_ERASE_BLOCK if part.is_ubi else 0,
                )
            )
    return tuple(sorted(slots, key=lambda item: item.offset))


# Nano 3 is the only currently admitted release profile.  Keep these slots
# literal: silently deriving them from a future image-map edit without also
# bumping ``model_profile_revision`` would defeat the revision binding.  The
# validator compares this tuple back to the live image-map registry and fails
# on drift.
_NANO3_RELEASE_SLOTS = (
    K230ReleaseSlot("spl_1", "spl", 0x00000000, 0x00080000, 0),
    K230ReleaseSlot("spl_2", "spl", 0x00080000, 0x00080000, 0),
    K230ReleaseSlot("uboot_1", "uboot", 0x00100000, 0x00100000, 0),
    K230ReleaseSlot("uboot_2", "uboot", 0x00200000, 0x00100000, 0),
    K230ReleaseSlot("uboot_env_1", "uboot_env", 0x00300000, 0x00080000, 0),
    K230ReleaseSlot("uboot_env_2", "uboot_env", 0x00380000, 0x00080000, 0),
    K230ReleaseSlot("linux_1", "linux", 0x00400000, 0x00800000, 0),
    K230ReleaseSlot("linux_2", "linux", 0x00C00000, 0x00800000, 0),
    K230ReleaseSlot(
        "rootfs_1", "rootfs", 0x01400000, 0x01800000, NAND_ERASE_BLOCK
    ),
    K230ReleaseSlot(
        "rootfs_2", "rootfs", 0x02C00000, 0x01800000, NAND_ERASE_BLOCK
    ),
    K230ReleaseSlot("app_1", "app", 0x04400000, 0x01000000, NAND_ERASE_BLOCK),
    K230ReleaseSlot("app_2", "app", 0x05400000, 0x01000000, NAND_ERASE_BLOCK),
)


def _slots_from_nano3s_sdk_windows() -> Tuple[K230ReleaseSlot, ...]:
    """Derive the 14 writable system slots from ``k230_nano3s_sdk.WINDOWS``.

    The 15th window in ``k230_nano3s_sdk.WINDOWS`` is the preserved ``data``
    region at ``200 MiB .. 256 MiB`` (recorded in ``data_offset`` / ``data_size``).
    """
    slots = []
    for name in _nano3s_sdk.ORDER:
        offset, size = _nano3s_sdk.WINDOWS[name]
        logical = name.rsplit("_", 1)[0]
        slots.append(
            K230ReleaseSlot(
                name=name,
                logical_part=logical,
                offset=offset,
                size=size,
                erase_size=size,
            )
        )
    return tuple(sorted(slots, key=lambda item: item.offset))


# Nano 3S 15-window SDK profile (14 writable A/B system windows + preserved
# ``data`` window at 200 MiB / 56 MiB = 256 MiB SPI-NAND). Kept literal and
# cross-checked against ``k230_nano3s_sdk.WINDOWS`` in ``_validate_profile``.
_NANO3S_SDK_RELEASE_SLOTS = (
    K230ReleaseSlot("uboot_spl_a", "uboot_spl", 0x00000000, 0x00080000, 0x00080000),
    K230ReleaseSlot("uboot_spl_b", "uboot_spl", 0x00080000, 0x00080000, 0x00080000),
    K230ReleaseSlot("uboot_a", "uboot", 0x00100000, 0x00200000, 0x00200000),
    K230ReleaseSlot("uboot_b", "uboot", 0x00300000, 0x00200000, 0x00200000),
    K230ReleaseSlot("uboot_env_a", "uboot_env", 0x00500000, 0x00080000, 0x00080000),
    K230ReleaseSlot("uboot_env_b", "uboot_env", 0x00580000, 0x00080000, 0x00080000),
    K230ReleaseSlot("rtt_a", "rtt", 0x00600000, 0x00400000, 0x00400000),
    K230ReleaseSlot("rtt_b", "rtt", 0x00A00000, 0x00400000, 0x00400000),
    K230ReleaseSlot("linux_a", "linux", 0x00E00000, 0x00800000, 0x00800000),
    K230ReleaseSlot("linux_b", "linux", 0x01600000, 0x00800000, 0x00800000),
    K230ReleaseSlot("rootfs_a", "rootfs", 0x01E00000, 0x03000000, 0x03000000),
    K230ReleaseSlot("rootfs_b", "rootfs", 0x04E00000, 0x03000000, 0x03000000),
    K230ReleaseSlot("app_a", "app", 0x07E00000, 0x00E00000, 0x00E00000),
    K230ReleaseSlot("app_b", "app", 0x08C00000, 0x00E00000, 0x00E00000),
)

# Fail-closed placeholder schema for Avalon Q (512 MiB K230 SPI-NAND).
# Deliberately NOT placed in K230_RELEASE_PROFILES until a held stock 512 MiB
# Avalon Q factory recovery donor master is hashed and pinned; `_profile("avalonq")`
# inspects this registry to emit a structured fail-closed error naming the
# exact missing donor provenance requirements.
K230_AVALONQ_PLACEHOLDER_SCHEMA: Dict[str, object] = {
    "schema": "dcent.k230.release-profile-placeholder.v1",
    "model": "avalonq",
    "display_name": "Avalon Q",
    "status": "fail_closed_awaiting_donor_master",
    "expected_nand_capacity_bytes": 0x20000000,  # 512 MiB SPI-NAND
    "expected_block_size": 0x800,
    "expected_erase_size": 0x20000,
    "required_provenance_fields": (
        "donor_revision",
        "donor_sha256",
        "fingerprint_profile_revision",
        "data_offset",
        "data_size",
        "slots",
    ),
    "reason": (
        "Avalon Q 512 MiB K230 SPI-NAND release profile is fail-closed until a "
        "held stock Avalon Q donor master and verified NAND window map are pinned."
    ),
}

K230_RELEASE_PLACEHOLDER_PROFILES: Dict[str, Dict[str, object]] = {
    "avalonq": K230_AVALONQ_PLACEHOLDER_SCHEMA,
}

K230_RELEASE_PROFILES: Dict[str, K230ReleaseProfile] = {
    "nano3": K230ReleaseProfile(
        model="nano3",
        display_name="Avalon Nano 3",
        model_profile_revision="nano3-kdimg-release-r1-recovery-master",
        fingerprint_profile_revision="nano3-r1-stock-chain",
        donor_revision="heater-nano3-master-b99a2358",
        donor_sha256=(
            "b99a2358592224b07b4ef9428181715d0dd8ed15585044a94d01e8c78fb830be"
        ),
        donor_description="heater_nano3_master_image.img factory recovery master",
        capacity=0x08000000,
        block_size=0x800,
        erase_size=0x20000,
        data_offset=0x06400000,
        data_size=0x01C00000,
        slots=_NANO3_RELEASE_SLOTS,
    ),
    "nano3s": K230ReleaseProfile(
        model="nano3s",
        display_name="Avalon Nano 3S",
        model_profile_revision="nano3s-sdk-15window-release-r1",
        fingerprint_profile_revision="nano3s-r1-udisk-fixed-chain",
        donor_revision="udisk-2026040201-9c6d602d",
        donor_sha256=(
            "9c6d602d4cc756c2d27eeaa5807ee80bedac9de855bcd38dedd77ca770a9c9ed"
        ),
        donor_description=(
            "Avalon Nano 3S 15-window SDK layout (14 A/B system windows + "
            "56 MiB preserved data@200 MiB; stock donor USB_UP.AUP 2026040201)"
        ),
        capacity=0x10000000,
        block_size=0x800,
        erase_size=0x20000,
        data_offset=0x0C800000,
        data_size=0x03800000,
        slots=_NANO3S_SDK_RELEASE_SLOTS,
    ),
}


def default_k230_release_manifest_path(image_path: str | Path) -> Path:
    """Return ``<image>.release.json`` without platform-specific rewriting."""

    return Path(f"{Path(image_path)}.release.json")


def default_k230_release_signature_path(manifest_path: str | Path) -> Path:
    """Return ``<manifest>.sig`` (raw 64-byte Ed25519 signature)."""

    return Path(f"{Path(manifest_path)}.sig")


def _profile(model: str) -> K230ReleaseProfile:
    try:
        profile = K230_RELEASE_PROFILES[model]
    except KeyError:
        placeholder = K230_RELEASE_PLACEHOLDER_PROFILES.get(model)
        if placeholder is not None:
            raise K230ReleaseManifestError(
                f"K230 model {model!r} is fail-closed (placeholder schema "
                f"{placeholder['schema']!r}): {placeholder['reason']}"
            ) from None
        raise K230ReleaseManifestError(
            f"no signed-release provenance profile for K230 model {model!r}; "
            f"available: {sorted(K230_RELEASE_PROFILES)}"
        ) from None
    _validate_profile(profile)
    return profile


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _decode_ed25519_public_key(data: bytes, *, label: str) -> bytes:
    """Decode one raw-hex or PEM Ed25519 public key without fallback."""

    stripped = data.strip()
    try:
        raw = bytes.fromhex(stripped.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raw = b""
    if len(raw) == 32:
        return raw
    try:
        key = serialization.load_pem_public_key(data)
    except Exception as exc:  # noqa: BLE001 - normalized fail-closed error
        raise K230ReleaseManifestError(
            f"{label} is not a raw-hex or PEM Ed25519 public key"
        ) from exc
    if not isinstance(key, Ed25519PublicKey):
        raise K230ReleaseManifestError(f"{label} is not an Ed25519 public key")
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _pinned_k230_release_public_key() -> bytes:
    """Return the K230 pin and reject environment trust-anchor substitution."""

    if not K230_RELEASE_PUBLIC_KEY_HEX:
        raise K230ReleaseManifestError(
            "dedicated production K230 release authority is not provisioned"
        )
    try:
        pinned = bytes.fromhex(K230_RELEASE_PUBLIC_KEY_HEX)
    except ValueError as exc:
        raise K230ReleaseManifestError(
            "compiled K230 release public-key pin is malformed"
        ) from exc
    if len(pinned) != 32:
        raise K230ReleaseManifestError(
            "compiled K230 release public-key pin is not 32 bytes"
        )

    override_hex = os.environ.get("DCENT_RELEASE_PUBKEY_HEX", "").strip()
    if override_hex:
        try:
            override = bytes.fromhex(override_hex)
        except ValueError as exc:
            raise K230ReleaseManifestError(
                "DCENT_RELEASE_PUBKEY_HEX cannot replace the pinned K230 release key"
            ) from exc
        if override != pinned:
            raise K230ReleaseManifestError(
                "DCENT_RELEASE_PUBKEY_HEX cannot replace the pinned K230 release key"
            )

    override_file = os.environ.get("DCENT_RELEASE_PUBKEY_FILE", "").strip()
    if override_file:
        try:
            data = Path(override_file).read_bytes()
        except OSError as exc:
            raise K230ReleaseManifestError(
                "DCENT_RELEASE_PUBKEY_FILE cannot replace the pinned K230 release key"
            ) from exc
        override = _decode_ed25519_public_key(
            data, label="DCENT_RELEASE_PUBKEY_FILE"
        )
        if override != pinned:
            raise K230ReleaseManifestError(
                "DCENT_RELEASE_PUBKEY_FILE cannot replace the pinned K230 release key"
            )
    return pinned


def _verify_pinned_k230_release_signature(
    *, manifest_bytes: bytes, signature: bytes
) -> None:
    public_key = _pinned_k230_release_public_key()
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, manifest_bytes
        )
    except Exception as exc:  # noqa: BLE001 - cryptography normalizes failures
        raise K230ReleaseManifestError(
            f"K230 release signature INVALID: {exc}"
        ) from exc


def _is_source_revision(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) in (40, 64)
        and all(character in "0123456789abcdef" for character in value)
    )


def _is_bounded_ascii_identifier(value: object) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= 256
        and value == value.strip()
        and all(0x21 <= ord(character) <= 0x7E for character in value)
    )


def _build_provenance_fact(provenance: K230BuildProvenance) -> dict:
    if not _is_source_revision(provenance.source_revision):
        raise K230ReleaseManifestError(
            "build provenance source revision must be 40 or 64 lowercase hex characters"
        )
    if not isinstance(provenance.clean_tree, bool):
        raise K230ReleaseManifestError(
            "build provenance clean_tree must be an explicit boolean"
        )
    identifiers = {
        "builder_id": provenance.builder_id,
        "image_tool_id": provenance.image_tool_id,
        "container_image": provenance.container_image,
    }
    for name, value in identifiers.items():
        if not _is_bounded_ascii_identifier(value):
            raise K230ReleaseManifestError(
                f"build provenance {name} must be a bounded printable identifier"
            )
    hashes = {
        "builder_sha256": provenance.builder_sha256,
        "image_tool_sha256": provenance.image_tool_sha256,
    }
    for name, value in hashes.items():
        if not _is_sha256(value):
            raise K230ReleaseManifestError(
                f"build provenance {name} must be lowercase SHA-256"
            )
    if (
        not isinstance(provenance.container_digest, str)
        or not provenance.container_digest.startswith("sha256:")
        or not _is_sha256(provenance.container_digest[7:])
    ):
        raise K230ReleaseManifestError(
            "build provenance container_digest must be an immutable sha256:<hex> digest"
        )
    if provenance.container_image.endswith(":latest"):
        raise K230ReleaseManifestError(
            "build provenance container_image must not use the mutable :latest tag"
        )
    return {
        "source": {
            "revision": provenance.source_revision,
            "clean_tree": provenance.clean_tree,
        },
        "builder": {
            "id": provenance.builder_id,
            "sha256": provenance.builder_sha256,
        },
        "image_tool": {
            "id": provenance.image_tool_id,
            "sha256": provenance.image_tool_sha256,
        },
        "container": {
            "image": provenance.container_image,
            "digest": provenance.container_digest,
        },
    }


def _generation_fact(model: str, profile_revision: str, generation: int) -> dict:
    if not isinstance(generation, int) or isinstance(generation, bool) or generation <= 0:
        raise K230ReleaseManifestError(
            "release generation must be a positive integer"
        )
    return {
        "release": generation,
        "ordering_scope": f"{model}/{profile_revision}",
        "semantics": K230_GENERATION_SEMANTICS,
        "device_counter_backend": K230_GENERATION_COUNTER_BACKEND,
        "device_counter_enforced": False,
        "anti_rollback_authorized": False,
        "downgrade_policy": K230_GENERATION_DOWNGRADE_POLICY,
    }


def _validate_profile(profile: K230ReleaseProfile) -> None:
    hashes = [profile.donor_sha256]
    if not all(_is_sha256(digest) for digest in hashes):
        raise K230ReleaseManifestError(
            f"release profile {profile.model!r} contains a malformed SHA-256"
        )
    if (
        profile.capacity <= 0
        or profile.block_size <= 0
        or profile.erase_size <= 0
        or profile.data_offset < 0
        or profile.data_size <= 0
        or profile.data_offset + profile.data_size != profile.capacity
    ):
        raise K230ReleaseManifestError(
            f"release profile {profile.model!r} has invalid NAND geometry"
        )
    if not profile.slots:
        raise K230ReleaseManifestError(
            f"release profile {profile.model!r} has no canonical slots"
        )
    names = [slot.name for slot in profile.slots]
    if len(names) != len(set(names)):
        raise K230ReleaseManifestError(
            f"release profile {profile.model!r} repeats a slot name"
        )
    previous_end = 0
    for slot in sorted(profile.slots, key=lambda item: item.offset):
        if (
            slot.offset < previous_end
            or slot.offset % profile.block_size
            or slot.size <= 0
            or slot.size % profile.block_size
            or slot.offset + slot.size > profile.data_offset
            or slot.erase_size not in (0, profile.erase_size, slot.size)
        ):
            raise K230ReleaseManifestError(
                f"release profile {profile.model!r} slot {slot.name!r} has "
                "invalid or overlapping geometry"
            )
        previous_end = slot.offset + slot.size

    # For production profiles, pin the release contract to the independent
    # installer fingerprint registry.  Synthetic test profiles use distinct
    # model keys and never enter this branch.
    fingerprint = K230_FINGERPRINT_PROFILES.get(profile.model)
    if fingerprint is not None:
        expected_slots = (
            _slots_from_nano3s_sdk_windows()
            if profile.model == "nano3s"
            else _slots_from_image_map(profile.model)
        )
        if expected_slots != profile.slots:
            raise K230ReleaseManifestError(
                f"release profile {profile.model!r} image-map drift; bump the "
                "model profile revision after review"
            )
        if fingerprint.profile_revision != profile.fingerprint_profile_revision:
            raise K230ReleaseManifestError(
                f"release profile {profile.model!r} fingerprint revision drift"
            )
        if fingerprint.capacity != profile.capacity:
            raise K230ReleaseManifestError(
                f"release profile {profile.model!r} capacity disagrees with fingerprint"
            )
        revision = next(
            (
                item
                for item in fingerprint.accepted_revisions
                if item.key == profile.donor_revision
            ),
            None,
        )
        if revision is None or revision.donor_sha256 != profile.donor_sha256:
            raise K230ReleaseManifestError(
                f"release profile {profile.model!r} donor disagrees with fingerprint"
            )


def _sha256_path(path: Path, *, max_bytes: Optional[int] = None) -> Tuple[str, int]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise K230ReleaseManifestError(f"cannot stat {path}: {exc}") from exc
    if size <= 0:
        raise K230ReleaseManifestError(f"artifact is empty: {path}")
    if max_bytes is not None and size > max_bytes:
        raise K230ReleaseManifestError(
            f"artifact {path} is {size} bytes, above the {max_bytes}-byte bound"
        )
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise K230ReleaseManifestError(f"cannot hash {path}: {exc}") from exc
    return digest.hexdigest(), size


def _sha256_region(path: Path, offset: int, size: int) -> str:
    digest = hashlib.sha256()
    remaining = size
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            while remaining:
                chunk = handle.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise K230ReleaseManifestError(
                        f"donor {path} ended inside [{offset:#x}, {offset + size:#x})"
                    )
                digest.update(chunk)
                remaining -= len(chunk)
    except OSError as exc:
        raise K230ReleaseManifestError(f"cannot read donor {path}: {exc}") from exc
    return digest.hexdigest()


def _load_verified_kdimg(path: Path) -> KdImage:
    try:
        image = load_kdimg(path)
        image.verify_all()
    except (OSError, KdimgError) as exc:
        raise K230ReleaseManifestError(f"invalid KDIMG {path}: {exc}") from exc
    return image


def _slot_index(profile: K230ReleaseProfile) -> Dict[str, K230ReleaseSlot]:
    return {slot.name: slot for slot in profile.slots}


def _validate_kdimg_slots(
    image: KdImage,
    profile: K230ReleaseProfile,
    *,
    label: str,
) -> Dict[str, KdimgPartition]:
    canonical = _slot_index(profile)
    observed: Dict[str, KdimgPartition] = {}
    is_nano3s_sdk = profile.model == "nano3s"
    for part in image.partitions:
        if (
            is_nano3s_sdk
            and part.name == "data"
            and part.nand_offset == profile.data_offset
            and part.erase_size == profile.data_size
        ):
            # Nano 3S SDK full .kdimg embeds the 15th ``data`` window entry,
            # which is excluded from system writes by the data-preservation gate.
            continue
        slot = canonical.get(part.name)
        if slot is None:
            raise K230ReleaseManifestError(
                f"{label} contains non-canonical {profile.model} slot {part.name!r}"
            )
        if part.name in observed:
            raise K230ReleaseManifestError(
                f"{label} repeats canonical slot {part.name!r}"
            )
        if is_nano3s_sdk:
            expected_max = (
                slot.size - _nano3s_sdk.MIB
                if part.name.startswith(("rootfs_", "app_"))
                else slot.size
            )
            geometry_ok = (
                part.nand_offset == slot.offset
                and part.erase_size == slot.erase_size
                and part.max_size == expected_max
                and 0 < part.part_size == part.content_size <= expected_max
            )
        else:
            geometry_ok = (
                part.nand_offset == slot.offset
                and part.part_size == slot.size
                and part.erase_size == slot.erase_size
                and part.max_size == slot.size
            )
        if not geometry_ok:
            raise K230ReleaseManifestError(
                f"{label} slot {part.name!r} geometry/erase policy differs "
                "from the canonical model profile"
            )
        if part.nand_offset + part.part_size > profile.data_offset:
            raise K230ReleaseManifestError(
                f"{label} slot {part.name!r} overlaps the preserved data region"
            )
        if part.content_size <= 0:
            raise K230ReleaseManifestError(
                f"{label} slot {part.name!r} has no payload"
            )
        observed[part.name] = part
    if not observed:
        raise K230ReleaseManifestError(f"{label} contains no writable slots")
    return observed


def _write_fact(
    image: KdImage,
    part: KdimgPartition,
    slot: K230ReleaseSlot,
    donor_slot_sha256: str,
) -> dict:
    padded = image.read_part_data(part)
    padded_sha256 = hashlib.sha256(padded).hexdigest()
    mutated = padded_sha256 != donor_slot_sha256
    return {
        "name": slot.name,
        "logical_part": slot.logical_part,
        "offset": slot.offset,
        "size": slot.size,
        "erase_size": slot.erase_size,
        "content_size": part.content_size,
        "payload_sha256": part.content_sha256.hex(),
        "padded_write_sha256": padded_sha256,
        "donor_slot_sha256": donor_slot_sha256,
        "source": "dcent-mutation" if mutated else "pinned-donor-identical",
    }


def _evidence_facts(paths: Sequence[str | Path]) -> list[dict]:
    if len(paths) > MAX_K230_RELEASE_EVIDENCE_FILES:
        raise K230ReleaseManifestError(
            f"too many evidence files ({len(paths)} > {MAX_K230_RELEASE_EVIDENCE_FILES})"
        )
    facts = []
    seen = set()
    for item in paths:
        path = Path(item)
        evidence_id = path.name
        if not evidence_id or evidence_id in seen:
            raise K230ReleaseManifestError(
                "evidence basenames must be non-empty and unique"
            )
        digest, size = _sha256_path(
            path, max_bytes=MAX_K230_RELEASE_EVIDENCE_BYTES
        )
        facts.append({"id": evidence_id, "sha256": digest, "size_bytes": size})
        seen.add(evidence_id)
    return sorted(facts, key=lambda item: item["id"])


def _read_bounded_file(path: Path, *, maximum: int, label: str) -> bytes:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise K230ReleaseManifestError(f"{label} is required: {path} ({exc})") from exc
    if size <= 0 or size > maximum:
        raise K230ReleaseManifestError(
            f"{label} size {size} is outside 1..{maximum} bytes"
        )
    try:
        return path.read_bytes()
    except OSError as exc:
        raise K230ReleaseManifestError(f"cannot read {label}: {path} ({exc})") from exc


def _verify_nano3_safety_bundle(
    *,
    model: str,
    model_profile_revision: str,
    qualification_path: str | Path,
    qualification_signature_path: str | Path,
    safety_public_key_path: str | Path,
    safety_evidence_root: str | Path,
    authorization_class: str,
    verification_time_utc: int,
) -> tuple[dict, Nano3ProductionQualificationVerification, bytes]:
    """Verify and project the separately signed physical-safety record."""

    required_inputs = {
        "--k230-safety-qualification": qualification_path,
        "--k230-safety-signature": qualification_signature_path,
        "--k230-safety-public-key": safety_public_key_path,
        "--k230-safety-evidence-root": safety_evidence_root,
        "--k230-authorization-class": authorization_class,
    }
    missing_inputs = [name for name, value in required_inputs.items() if value is None]
    if missing_inputs:
        raise K230ReleaseManifestError(
            "schema-v5 K230 release admission requires " + ", ".join(missing_inputs)
        )

    if authorization_class == NANO3_NATIVE_PRODUCTION_SCOPE:
        raise K230ReleaseManifestError(
            "Nano 3 native-production release admission remains closed until "
            "the final-image runtime qualification/latch attestation gate is implemented"
        )
    if authorization_class != NANO3_PROTECTED_COEXISTENCE_SCOPE:
        raise K230ReleaseManifestError(
            f"unsupported Nano 3 authorization class {authorization_class!r}"
        )
    if model != "nano3":
        raise K230ReleaseManifestError(
            "Nano 3 production-safety qualification cannot authorize another model"
        )
    if not K230_NANO3_SAFETY_PUBLIC_KEY_HEX:
        raise K230ReleaseManifestError(
            "dedicated Nano 3 safety authority is not provisioned"
        )

    record = _read_bounded_file(
        Path(qualification_path),
        maximum=MAX_NANO3_QUALIFICATION_RECORD_BYTES,
        label="Nano 3 safety qualification record",
    )
    signature = _read_bounded_file(
        Path(qualification_signature_path),
        maximum=64,
        label="Nano 3 safety qualification signature",
    )
    if len(signature) != 64:
        raise K230ReleaseManifestError(
            "Nano 3 safety qualification signature must be exactly 64 raw bytes"
        )
    encoded_public_key = _read_bounded_file(
        Path(safety_public_key_path),
        maximum=MAX_K230_SAFETY_PUBLIC_KEY_BYTES,
        label="Nano 3 safety public key",
    )
    safety_public_key = _decode_ed25519_public_key(
        encoded_public_key, label="Nano 3 safety public key"
    )
    try:
        pinned_safety_public_key = bytes.fromhex(
            K230_NANO3_SAFETY_PUBLIC_KEY_HEX
        )
    except ValueError as exc:
        raise K230ReleaseManifestError(
            "compiled Nano 3 safety public-key pin is malformed"
        ) from exc
    if len(pinned_safety_public_key) != 32:
        raise K230ReleaseManifestError(
            "compiled Nano 3 safety public-key pin is not 32 bytes"
        )
    if safety_public_key != pinned_safety_public_key:
        raise K230ReleaseManifestError(
            "supplied Nano 3 safety public key does not match the independent pin"
        )
    safety_public_key_sha256 = hashlib.sha256(safety_public_key).hexdigest()
    safety_trust_anchor_id = f"ed25519-sha256:{safety_public_key_sha256}"
    if safety_trust_anchor_id != K230_NANO3_SAFETY_KEY_ID:
        raise K230ReleaseManifestError(
            "compiled Nano 3 safety key ID does not match its public-key pin"
        )
    if safety_trust_anchor_id == K230_RELEASE_KEY_ID:
        raise K230ReleaseManifestError(
            "Nano 3 safety approval must use an authority distinct from the K230 release key"
        )
    try:
        verification = verify_nano3_production_qualification(
            record_bytes=record,
            signature=signature,
            safety_public_key=safety_public_key,
            expected_trust_anchor_id=safety_trust_anchor_id,
            expected_scope=authorization_class,
            verification_time_utc=verification_time_utc,
            evidence_root=safety_evidence_root,
        )
    except Nano3ProductionQualificationError as exc:
        raise K230ReleaseManifestError(
            f"Nano 3 production-safety qualification rejected: {exc}"
        ) from exc

    qualification = verification.qualification
    if (
        qualification.target.model != model
        or qualification.target.model_profile_revision != model_profile_revision
    ):
        raise K230ReleaseManifestError(
            "Nano 3 safety qualification target/profile does not match the release"
        )
    fact = {
        "authorization_class": authorization_class,
        "qualification_record": {
            "schema": qualification.schema,
            "record_id": qualification.record_id,
            "record_generation": qualification.record_generation,
            "sha256": verification.record_sha256,
            "size_bytes": len(record),
        },
        "safety_signature": {
            "algorithm": "ed25519",
            "trust_anchor_id": safety_trust_anchor_id,
            "public_key_sha256": verification.safety_public_key_sha256,
            "signature_sha256": hashlib.sha256(signature).hexdigest(),
            "size_bytes": len(signature),
            "detached": True,
        },
        "target": asdict(qualification.target),
        "power_chain": asdict(qualification.power_chain),
        "operating_envelope": asdict(qualification.operating_envelope),
        "cut_envelope": asdict(qualification.cut_envelope),
        "evidence": [asdict(item) for item in qualification.evidence],
        "validity": {
            "valid_from_utc": qualification.safety_approval.valid_from_utc,
            "valid_until_utc": qualification.safety_approval.valid_until_utc,
        },
        "destructive_flash_under_interlock_authorized": (
            qualification.safety_approval.destructive_flash_under_interlock_authorized
        ),
        "verification_policy": {
            "clock_source": "host-wall-clock-untrusted-record-window-check-only",
            "validity_rechecked_before_each_admission": True,
        },
    }
    return fact, verification, safety_public_key


def _protected_runtime_fact(
    *,
    image_sha256: str,
    image: KdImage,
    writes: Sequence[Mapping[str, object]],
    source_revision: str,
) -> dict:
    """Admit only an exact, previously extracted stock-coexistence image."""

    profile = _NANO3_PROTECTED_RUNTIME_PROFILES.get(image_sha256)
    if profile is None:
        raise K230ReleaseManifestError(
            "protected coexistence image is not in the reviewed final-UBIFS allowlist"
        )
    if source_revision != profile["source_revision"]:
        raise K230ReleaseManifestError(
            "protected coexistence source revision does not match its runtime allowlist"
        )
    write_names = [item.get("name") for item in writes]
    if write_names != ["rootfs_1", "rootfs_2"]:
        raise K230ReleaseManifestError(
            "protected coexistence requires the exact rootfs_1/rootfs_2 write set"
        )
    if [part.name for part in image.partitions] != ["rootfs_1", "rootfs_2"]:
        raise K230ReleaseManifestError(
            "protected coexistence KDIMG must contain rootfs A/B only"
        )
    if image.image_info != profile["image_info"] or image.board_info != profile["board_info"]:
        raise K230ReleaseManifestError(
            "protected coexistence KDIMG identity is not the reviewed runtime image"
        )
    expected_writes = profile["writes"]
    for item in writes:
        name = item["name"]
        expected = expected_writes[name]
        if (
            item.get("content_size") != expected["content_size"]
            or item.get("payload_sha256") != expected["payload_sha256"]
            or item.get("padded_write_sha256") != expected["padded_write_sha256"]
            or item.get("source") != "dcent-mutation"
        ):
            raise K230ReleaseManifestError(
                f"protected coexistence slot {name!r} differs from the reviewed runtime"
            )
    return {
        "profile_revision": profile["profile_revision"],
        "verification_method": (
            "exact-final-kdimg-sha256-to-reviewed-dual-ubifs-extraction"
        ),
        "image_sha256": image_sha256,
        "source_revision": source_revision,
        "write_set": ["rootfs_1", "rootfs_2"],
        "execution_profile": "nano3-rootfs-recovery-first-r1",
        "required_stock_owner": "btcminer",
        "dcentrald_autostart_authorized": False,
        "native_energization_authorized": False,
        "independent_interlock_required_during_flash_and_boot": True,
        "embedded_daemon": {
            "sha256": profile["daemon_sha256"],
            "size_bytes": profile["daemon_size_bytes"],
        },
        "semantic_verifier": {
            "id": "projects/dcentos-avalon/scripts/verify_nano3_coexistence_image.sh",
            "sha256": profile["semantic_verifier_sha256"],
            "rootfs_a_round_trip": True,
            "rootfs_b_round_trip": True,
            "stock_rcs_preserved": True,
            "runtime_mode_stock_owner_verified": True,
            "dcentrald_autostart_absent": True,
            "operator_private_keys_absent": True,
            "reusable_ssh_host_keys_absent": True,
        },
    }


def _promotion_predecessor_fact(
    *,
    image_path: Path,
    rollback_path: Path,
    model: str,
    release_generation: int,
    predecessor_manifest_path: str | Path,
    predecessor_signature_path: str | Path,
    predecessor_deployment_permit_path: str | Path,
    predecessor_deployment_permit_signature_path: str | Path,
    safety_qualification_path: str | Path,
    safety_qualification_signature_path: str | Path,
    safety_public_key_path: str | Path,
    safety_evidence_root: str | Path,
    authorization_class: str,
    safety_verification: Nano3ProductionQualificationVerification,
    safety_public_key: bytes,
    verification_time_utc: int,
) -> tuple[dict, Nano3DeploymentPermitSignatureVerification]:
    """Verify and project the exact signed first-deployment predecessor."""

    candidate_manifest = Path(predecessor_manifest_path)
    candidate_signature = Path(predecessor_signature_path)
    permit_path = Path(predecessor_deployment_permit_path)
    permit_signature_path = Path(predecessor_deployment_permit_signature_path)
    candidate = verify_k230_release_bundle(
        image_path=image_path,
        model=model,
        erase_data=False,
        manifest_path=candidate_manifest,
        signature_path=candidate_signature,
        rollback_path=rollback_path,
        safety_qualification_path=safety_qualification_path,
        safety_qualification_signature_path=safety_qualification_signature_path,
        safety_public_key_path=safety_public_key_path,
        safety_evidence_root=safety_evidence_root,
        expected_authorization_class=authorization_class,
        verification_time_utc=verification_time_utc,
    )
    if candidate.release_phase != K230_RELEASE_PHASE_FIRST_DEPLOYMENT:
        raise K230ReleaseManifestError(
            "production predecessor is not a signed first-deployment release"
        )
    if release_generation != candidate.release_generation + 1:
        raise K230ReleaseManifestError(
            "production generation must be exactly predecessor generation + 1"
        )
    qualification = safety_verification.qualification
    if (
        candidate.image_sha256 != _sha256_path(image_path)[0]
        or candidate.qualification_record_sha256
        != safety_verification.record_sha256
        or candidate.hardware_revision != qualification.target.hardware_revision
        or candidate.fixture_asset_id
        != qualification.power_chain.fixture.asset_id
        or candidate.charger_asset_id
        != qualification.power_chain.charger.asset_id
        or candidate.cable_asset_id
        != qualification.power_chain.output_cable.asset_id
    ):
        raise K230ReleaseManifestError(
            "production predecessor release/safety identity mismatch"
        )

    permit_bytes = _read_bounded_file(
        permit_path,
        maximum=NANO3_DEPLOYMENT_PERMIT_MAX_BYTES,
        label="Nano 3 predecessor deployment permit",
    )
    permit_signature = _read_bounded_file(
        permit_signature_path,
        maximum=NANO3_DEPLOYMENT_PERMIT_SIGNATURE_BYTES,
        label="Nano 3 predecessor deployment permit signature",
    )
    if len(permit_signature) != NANO3_DEPLOYMENT_PERMIT_SIGNATURE_BYTES:
        raise K230ReleaseManifestError(
            "Nano 3 predecessor deployment permit signature must be exactly 64 raw bytes"
        )
    try:
        parsed_permit = parse_nano3_deployment_permit(permit_bytes)
        permit_verification = verify_nano3_deployment_permit_signature(
            record_bytes=permit_bytes,
            signature=permit_signature,
            safety_public_key=safety_public_key,
            expected_safety_key_id=(
                qualification.safety_approval.trust_anchor_id
            ),
            expected_manifest_sha256=candidate.manifest_sha256,
            expected_image_sha256=candidate.image_sha256,
            expected_qualification_record_sha256=(
                candidate.qualification_record_sha256
            ),
            expected_model=candidate.model,
            expected_model_profile_revision=candidate.model_profile_revision,
            expected_hardware_revision=candidate.hardware_revision,
            expected_unit_asset_id=parsed_permit.target.unit_asset_id,
            expected_fixture_asset_id=candidate.fixture_asset_id,
            expected_charger_asset_id=candidate.charger_asset_id,
            expected_cable_asset_id=candidate.cable_asset_id,
        )
    except Nano3DeploymentPermitError as exc:
        raise K230ReleaseManifestError(
            f"Nano 3 predecessor deployment permit rejected: {exc}"
        ) from exc
    permit = permit_verification.permit
    return (
        {
            "scope": K230_PROMOTION_SCOPE_EXACT_UNIT,
            "predecessor_manifest": {
                "id": candidate_manifest.name,
                "sha256": candidate.manifest_sha256,
                "size_bytes": candidate_manifest.stat().st_size,
                "release_generation": candidate.release_generation,
                "release_phase": candidate.release_phase,
            },
            "predecessor_signature": {
                "id": candidate_signature.name,
                "sha256": _sha256_path(
                    candidate_signature,
                    max_bytes=MAX_K230_RELEASE_SIGNATURE_BYTES,
                )[0],
                "size_bytes": candidate_signature.stat().st_size,
                "algorithm": K230_RELEASE_SIGNATURE_ALGORITHM,
            },
            "deployment_permit": {
                "id": permit_path.name,
                "sha256": permit_verification.permit_sha256,
                "size_bytes": len(permit_bytes),
                "signature_id": permit_signature_path.name,
                "signature_sha256": hashlib.sha256(
                    permit_signature
                ).hexdigest(),
                "signature_size_bytes": len(permit_signature),
                "permit_id": permit.permit_id,
                "operation_nonce": permit.operation_nonce,
                "issued_at_utc": permit.validity.issued_at_utc,
                "expires_at_utc": permit.validity.expires_at_utc,
                "unit_asset_id": permit.target.unit_asset_id,
                "hardware_revision": permit.target.hardware_revision,
            },
        },
        permit_verification,
    )


def _protected_live_proof_fact(
    *,
    record_path: str | Path,
    signature_path: str | Path,
    evidence_root: str | Path,
    image_sha256: str,
    safety_verification: Nano3ProductionQualificationVerification,
    safety_public_key: bytes,
    expected_candidate_manifest_sha256: str,
    expected_candidate_release_generation: int,
    expected_candidate_release_phase: str,
    expected_deployment_permit_id: str,
    expected_deployment_permit_sha256: str,
    expected_capture_challenge: str,
    expected_unit_asset_id: str,
    expected_kernel_release: str,
    expected_rootfs_slot: str,
    verification_time_utc: int,
) -> dict:
    """Re-hash and project one exact-image protected live proof."""

    runtime = _NANO3_PROTECTED_RUNTIME_PROFILES.get(image_sha256)
    if runtime is None:
        raise K230ReleaseManifestError(
            "protected live proof image is not in the reviewed runtime allowlist"
        )
    record_path = Path(record_path)
    record_bytes = _read_bounded_file(
        record_path,
        maximum=MAX_NANO3_PROTECTED_PROOF_BYTES,
        label="Nano 3 protected live proof",
    )
    signature_path = Path(signature_path)
    proof_signature = _read_bounded_file(
        signature_path,
        maximum=K230_LIVE_PROOF_SIGNATURE_BYTES,
        label="Nano 3 protected live-proof safety signature",
    )
    if len(proof_signature) != K230_LIVE_PROOF_SIGNATURE_BYTES:
        raise K230ReleaseManifestError(
            "Nano 3 protected live-proof safety signature must be exactly 64 raw bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(safety_public_key).verify(
            proof_signature, record_bytes
        )
    except (InvalidSignature, ValueError) as exc:
        raise K230ReleaseManifestError(
            "Nano 3 protected live-proof safety signature is invalid"
        ) from exc
    qualification = safety_verification.qualification
    try:
        verification = verify_nano3_protected_coexistence_proof(
            record_bytes=record_bytes,
            evidence_root=evidence_root,
            expected_bindings=Nano3ProtectedExpectedBindings(
                image_sha256=image_sha256,
                qualification_sha256=safety_verification.record_sha256,
                candidate_manifest_sha256=(
                    expected_candidate_manifest_sha256
                ),
                candidate_release_generation=(
                    expected_candidate_release_generation
                ),
                candidate_release_phase=expected_candidate_release_phase,
                deployment_permit_id=expected_deployment_permit_id,
                deployment_permit_sha256=expected_deployment_permit_sha256,
                model=qualification.target.model,
                model_profile_revision=qualification.target.model_profile_revision,
                hardware_revision=qualification.target.hardware_revision,
                unit_asset_id=expected_unit_asset_id,
                capture_challenge=expected_capture_challenge,
                kernel_release=expected_kernel_release,
                rootfs_slot=expected_rootfs_slot,
                btcminer_executable_sha256=runtime["stock_btcminer_sha256"],
                btcminer_process_owner=runtime["stock_btcminer_process_owner"],
            ),
            qualification_envelope=Nano3ProtectedQualificationEnvelope(
                minimum_fan_rpm=(
                    qualification.operating_envelope.minimum_fan_rpm
                ),
                maximum_inlet_temperature_millic=(
                    qualification.operating_envelope.maximum_inlet_temperature_millic
                ),
                maximum_outlet_temperature_millic=(
                    qualification.operating_envelope.maximum_outlet_temperature_millic
                ),
            ),
            verification_window=Nano3ProtectedVerificationWindow(
                verification_time_utc=verification_time_utc,
                maximum_proof_age_s=MAX_NANO3_PROTECTED_PROOF_AGE_S,
                minimum_observation_duration_s=(
                    K230_PROTECTED_PROOF_MINIMUM_OBSERVATION_SECONDS
                ),
                maximum_observation_duration_s=(
                    K230_PROTECTED_PROOF_MAXIMUM_OBSERVATION_SECONDS
                ),
            ),
        )
    except Nano3ProtectedCoexistenceProofError as exc:
        raise K230ReleaseManifestError(
            f"Nano 3 protected live proof rejected: {exc}"
        ) from exc
    return {
        "record": {
            "id": record_path.name,
            "sha256": verification.proof_sha256,
            "size_bytes": len(record_bytes),
        },
        "safety_signature": {
            "id": signature_path.name,
            "sha256": hashlib.sha256(proof_signature).hexdigest(),
            "size_bytes": len(proof_signature),
            "algorithm": "ed25519",
            "safety_key_id": (
                safety_verification.qualification.safety_approval.trust_anchor_id
            ),
            "detached": True,
        },
        "scope": verification.scope,
        "proof": json.loads(
            json.dumps(
                asdict(verification.proof),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            )
        ),
        "accepted_share_delta": verification.accepted_share_delta,
        "observation_duration_s": verification.observation_duration_s,
        "evidence_total_bytes": verification.evidence_total_bytes,
        "evidence_files_verified": list(verification.evidence_files_verified),
        "verification_policy": {
            "maximum_proof_age_s": MAX_NANO3_PROTECTED_PROOF_AGE_S,
            "minimum_observation_duration_s": (
                K230_PROTECTED_PROOF_MINIMUM_OBSERVATION_SECONDS
            ),
            "maximum_observation_duration_s": (
                K230_PROTECTED_PROOF_MAXIMUM_OBSERVATION_SECONDS
            ),
        },
    }


def canonical_k230_release_manifest_bytes(manifest: Mapping[str, object]) -> bytes:
    """Serialize the closed sidecar format deterministically."""

    return (
        json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")


def build_k230_release_manifest(
    *,
    image_path: str | Path,
    donor_path: str | Path,
    rollback_path: str | Path,
    model: str,
    expected_mutation_slots: Sequence[str],
    build_provenance: K230BuildProvenance,
    release_generation: int,
    safety_qualification_path: str | Path | None = None,
    safety_qualification_signature_path: str | Path | None = None,
    safety_public_key_path: str | Path | None = None,
    safety_evidence_root: str | Path | None = None,
    authorization_class: str | None = None,
    verification_time_utc: int | None = None,
    release_phase: str = K230_RELEASE_PHASE_PRODUCTION,
    protected_live_proof_path: str | Path | None = None,
    protected_live_proof_signature_path: str | Path | None = None,
    protected_live_proof_evidence_root: str | Path | None = None,
    predecessor_manifest_path: str | Path | None = None,
    predecessor_signature_path: str | Path | None = None,
    predecessor_deployment_permit_path: str | Path | None = None,
    predecessor_deployment_permit_signature_path: str | Path | None = None,
    proof_level: str = "offline-donor-diff-and-rollback-byte-exact",
    rollback_proof_level: str = "offline-byte-exact-against-pinned-donor",
    proof_evidence_paths: Sequence[str | Path] = (),
    rollback_evidence_paths: Sequence[str | Path] = (),
) -> bytes:
    """Build a canonical unsigned manifest after donor/rollback comparison.

    The returned bytes MUST be signed externally with the D-Central release
    key.  This function never reads, accepts, or creates a private key.
    ``expected_mutation_slots`` is mandatory release-operator intent: an
    unexpected changed slot fails before a manifest can be emitted.
    """

    profile = _profile(model)
    actual_verification_time_utc = (
        int(time.time()) if verification_time_utc is None else verification_time_utc
    )
    production_safety, safety_verification, safety_public_key = (
        _verify_nano3_safety_bundle(
            model=profile.model,
            model_profile_revision=profile.model_profile_revision,
            qualification_path=safety_qualification_path,
            qualification_signature_path=safety_qualification_signature_path,
            safety_public_key_path=safety_public_key_path,
            safety_evidence_root=safety_evidence_root,
            authorization_class=authorization_class,
            verification_time_utc=actual_verification_time_utc,
        )
    )
    provenance_fact = _build_provenance_fact(build_provenance)
    generation_fact = _generation_fact(
        profile.model, profile.model_profile_revision, release_generation
    )
    if proof_level not in K230_PROOF_LEVELS:
        raise K230ReleaseManifestError(f"unsupported proof level {proof_level!r}")
    if rollback_proof_level not in K230_ROLLBACK_PROOF_LEVELS:
        raise K230ReleaseManifestError(
            f"unsupported rollback proof level {rollback_proof_level!r}"
        )

    image_path = Path(image_path)
    donor_path = Path(donor_path)
    rollback_path = Path(rollback_path)

    donor_sha256, donor_size = _sha256_path(
        donor_path, max_bytes=profile.capacity
    )
    if donor_size != profile.capacity or donor_sha256 != profile.donor_sha256:
        raise K230ReleaseManifestError(
            f"donor mismatch for {profile.display_name}: size={donor_size:#x}, "
            f"sha256={donor_sha256}; expected size={profile.capacity:#x}, "
            f"sha256={profile.donor_sha256}"
        )

    image_sha256, image_size = _sha256_path(
        image_path, max_bytes=profile.capacity * 2
    )
    image = _load_verified_kdimg(image_path)
    if image.chip_info != "k230":
        raise K230ReleaseManifestError(
            f"image chip_info {image.chip_info!r} is not the canonical 'k230'"
        )
    image_parts = _validate_kdimg_slots(image, profile, label="release image")

    canonical = _slot_index(profile)
    writes = []
    for slot in profile.slots:
        part = image_parts.get(slot.name)
        if part is None:
            continue
        donor_slot_sha256 = _sha256_region(donor_path, slot.offset, slot.size)
        writes.append(_write_fact(image, part, slot, donor_slot_sha256))

    mutation_slots = tuple(
        fact["name"] for fact in writes if fact["source"] == "dcent-mutation"
    )
    declared_mutations = tuple(expected_mutation_slots)
    if len(set(declared_mutations)) != len(declared_mutations):
        raise K230ReleaseManifestError("expected mutation slots contain duplicates")
    unknown_expected = [name for name in declared_mutations if name not in canonical]
    if unknown_expected:
        raise K230ReleaseManifestError(
            f"expected mutation slots are not canonical: {unknown_expected}"
        )
    expected = tuple(
        sorted(declared_mutations, key=lambda name: canonical[name].offset)
    )
    if mutation_slots != expected:
        raise K230ReleaseManifestError(
            f"mechanical donor diff is {list(mutation_slots)}, but release intent "
            f"declares {list(expected)}"
        )
    if not mutation_slots:
        raise K230ReleaseManifestError(
            "release image is byte-identical to the donor in every write slot"
        )

    rollback_sha256, rollback_size = _sha256_path(
        rollback_path, max_bytes=profile.capacity * 2
    )
    rollback = _load_verified_kdimg(rollback_path)
    rollback_parts = _validate_kdimg_slots(
        rollback, profile, label="rollback image"
    )
    restored = []
    writes_by_name = {fact["name"]: fact for fact in writes}
    for slot_name in mutation_slots:
        part = rollback_parts.get(slot_name)
        if part is None:
            raise K230ReleaseManifestError(
                f"rollback image does not cover mutated slot {slot_name!r}"
            )
        rollback_write_sha256 = hashlib.sha256(
            rollback.read_part_data(part)
        ).hexdigest()
        if rollback_write_sha256 != writes_by_name[slot_name]["donor_slot_sha256"]:
            raise K230ReleaseManifestError(
                f"rollback slot {slot_name!r} is not byte-exact to the pinned donor"
            )
        restored.append(slot_name)

    production_safety["runtime_attestation"] = _protected_runtime_fact(
        image_sha256=image_sha256,
        image=image,
        writes=writes,
        source_revision=build_provenance.source_revision,
    )

    if release_phase not in K230_RELEASE_PHASES:
        raise K230ReleaseManifestError(
            f"unsupported K230 release phase {release_phase!r}"
        )
    typed_live_proof = None
    promotion_fact = None
    effective_proof_evidence = list(proof_evidence_paths)
    if release_phase == K230_RELEASE_PHASE_FIRST_DEPLOYMENT:
        if proof_level != K230_FIRST_DEPLOYMENT_PROOF_LEVEL:
            raise K230ReleaseManifestError(
                "first deployment requires its exact safety-permit proof level"
            )
        if any(
            value is not None
            for value in (
                protected_live_proof_path,
                protected_live_proof_signature_path,
                protected_live_proof_evidence_root,
                predecessor_manifest_path,
                predecessor_signature_path,
                predecessor_deployment_permit_path,
                predecessor_deployment_permit_signature_path,
            )
        ):
            raise K230ReleaseManifestError(
                "first-deployment manifest cannot claim a live proof"
            )
    else:
        if proof_level != "bench-stock-hashing-observed":
            raise K230ReleaseManifestError(
                "production promotion requires exact bench-stock-hashing-observed proof"
            )
        required_live_inputs = {
            "protected_live_proof_path": protected_live_proof_path,
            "protected_live_proof_signature_path": (
                protected_live_proof_signature_path
            ),
            "protected_live_proof_evidence_root": (
                protected_live_proof_evidence_root
            ),
            "predecessor_manifest_path": predecessor_manifest_path,
            "predecessor_signature_path": predecessor_signature_path,
            "predecessor_deployment_permit_path": (
                predecessor_deployment_permit_path
            ),
            "predecessor_deployment_permit_signature_path": (
                predecessor_deployment_permit_signature_path
            ),
        }
        missing_live_inputs = [
            name for name, value in required_live_inputs.items() if value is None
        ]
        if missing_live_inputs:
            raise K230ReleaseManifestError(
                "production promotion requires " + ", ".join(missing_live_inputs)
            )
        promotion_fact, predecessor_permit = _promotion_predecessor_fact(
            image_path=image_path,
            rollback_path=rollback_path,
            model=model,
            release_generation=release_generation,
            predecessor_manifest_path=predecessor_manifest_path,
            predecessor_signature_path=predecessor_signature_path,
            predecessor_deployment_permit_path=(
                predecessor_deployment_permit_path
            ),
            predecessor_deployment_permit_signature_path=(
                predecessor_deployment_permit_signature_path
            ),
            safety_qualification_path=safety_qualification_path,
            safety_qualification_signature_path=(
                safety_qualification_signature_path
            ),
            safety_public_key_path=safety_public_key_path,
            safety_evidence_root=safety_evidence_root,
            authorization_class=authorization_class,
            safety_verification=safety_verification,
            safety_public_key=safety_public_key,
            verification_time_utc=actual_verification_time_utc,
        )
        permit = predecessor_permit.permit
        runtime = _NANO3_PROTECTED_RUNTIME_PROFILES.get(image_sha256)
        if runtime is None:
            raise K230ReleaseManifestError(
                "production promotion image is not in the reviewed runtime allowlist"
            )
        typed_live_proof = _protected_live_proof_fact(
            record_path=protected_live_proof_path,
            signature_path=protected_live_proof_signature_path,
            evidence_root=protected_live_proof_evidence_root,
            image_sha256=image_sha256,
            safety_verification=safety_verification,
            safety_public_key=safety_public_key,
            expected_candidate_manifest_sha256=(
                promotion_fact["predecessor_manifest"]["sha256"]
            ),
            expected_candidate_release_generation=(
                promotion_fact["predecessor_manifest"]["release_generation"]
            ),
            expected_candidate_release_phase=(
                promotion_fact["predecessor_manifest"]["release_phase"]
            ),
            expected_deployment_permit_id=permit.permit_id,
            expected_deployment_permit_sha256=(
                predecessor_permit.permit_sha256
            ),
            expected_capture_challenge=permit.operation_nonce,
            expected_unit_asset_id=permit.target.unit_asset_id,
            expected_kernel_release=runtime["kernel_release"],
            expected_rootfs_slot=runtime["rootfs_slot"],
            verification_time_utc=actual_verification_time_utc,
        )
        boot_observed_at = typed_live_proof["proof"]["boot"]["observed_at_utc"]
        if not (
            permit.validity.issued_at_utc
            <= boot_observed_at
            < permit.validity.expires_at_utc
        ):
            raise K230ReleaseManifestError(
                "protected live proof boot is outside the predecessor permit window"
            )
        proof_record_path = Path(protected_live_proof_path)
        if proof_record_path.name not in {
            Path(item).name for item in effective_proof_evidence
        }:
            effective_proof_evidence.append(proof_record_path)
    if not effective_proof_evidence:
        raise K230ReleaseManifestError(
            "schema-v5 destructive admission requires release proof evidence"
        )
    if rollback_proof_level != "bench-factory-restore-boot-observed":
        raise K230ReleaseManifestError(
            "schema-v5 destructive admission requires an observed factory restore"
        )
    if not rollback_evidence_paths:
        raise K230ReleaseManifestError(
            "schema-v5 destructive admission requires rollback proof evidence"
        )

    manifest = {
        "schema": K230_RELEASE_MANIFEST_SCHEMA,
        "release_phase": release_phase,
        "promotion": promotion_fact,
        "artifact": {
            "filename": image_path.name,
            "format": "kdimg-v2" if image.version == 2 else f"kdimg-v{image.version}",
            "image_sha256": image_sha256,
            "size_bytes": image_size,
            "image_info": image.image_info,
            "chip_info": image.chip_info,
            "board_info": image.board_info,
        },
        "target": {
            "model": profile.model,
            "display_name": profile.display_name,
            "model_profile_revision": profile.model_profile_revision,
            "installer_fingerprint_profile_revision": (
                profile.fingerprint_profile_revision
            ),
        },
        "build_provenance": provenance_fact,
        "generation": generation_fact,
        "donor": {
            "revision": profile.donor_revision,
            "sha256": profile.donor_sha256,
            "description": profile.donor_description,
            "bytes_embedded": False,
        },
        "geometry": {
            "medium": "spi-nand",
            "capacity_bytes": profile.capacity,
            "block_size_bytes": profile.block_size,
            "erase_size_bytes": profile.erase_size,
        },
        "persistent_data": {
            "policy": K230_PRESERVE_DATA_POLICY,
            "offset": profile.data_offset,
            "size": profile.data_size,
        },
        "execution": k230_execution_fact(profile.model, image_parts.values()),
        "writes": writes,
        "mutation_slots": list(mutation_slots),
        "rollback": {
            "filename": rollback_path.name,
            "format": "kdimg",
            "sha256": rollback_sha256,
            "size_bytes": rollback_size,
            "identity": f"{profile.model}/{profile.donor_revision}/stock-restore",
            "proof_level": rollback_proof_level,
            "verified_donor_exact_slots": restored,
            "evidence": _evidence_facts(rollback_evidence_paths),
        },
        "proof": {
            "level": proof_level,
            "evidence": _evidence_facts(effective_proof_evidence),
            "typed_live_proof": typed_live_proof,
        },
        "production_safety": production_safety,
        "release_signature": {
            "algorithm": K230_RELEASE_SIGNATURE_ALGORITHM,
            "required": True,
            "trust_anchor": K230_RELEASE_TRUST_ANCHOR,
            "key_id": K230_RELEASE_KEY_ID,
            "environment_override_policy": (
                K230_RELEASE_ENVIRONMENT_OVERRIDE_POLICY
            ),
            "detached": True,
        },
    }
    return canonical_k230_release_manifest_bytes(manifest)


def _reject_duplicate_json_keys(pairs: Iterable[Tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise K230ReleaseManifestError(f"manifest repeats JSON key {key!r}")
        result[key] = value
    return result


def _read_manifest(path: Path) -> Tuple[dict, bytes]:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise K230ReleaseManifestError(
            f"signed K230 release manifest is required: {path} ({exc})"
        ) from exc
    if size <= 0 or size > MAX_K230_RELEASE_MANIFEST_BYTES:
        raise K230ReleaseManifestError(
            f"release manifest size {size} is outside 1..{MAX_K230_RELEASE_MANIFEST_BYTES}"
        )
    try:
        raw = path.read_bytes()
        manifest = json.loads(
            raw.decode("ascii"), object_pairs_hook=_reject_duplicate_json_keys
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise K230ReleaseManifestError(f"cannot parse release manifest {path}: {exc}") from exc
    if not isinstance(manifest, dict):
        raise K230ReleaseManifestError("release manifest root must be an object")
    if canonical_k230_release_manifest_bytes(manifest) != raw:
        raise K230ReleaseManifestError(
            "release manifest is not canonical deterministic JSON"
        )
    return manifest, raw


def _require_dict(value: object, context: str) -> dict:
    if not isinstance(value, dict):
        raise K230ReleaseManifestError(f"manifest {context} must be an object")
    return value


def _require_exact_keys(value: dict, expected: set[str], context: str) -> None:
    actual = set(value)
    if actual != expected:
        raise K230ReleaseManifestError(
            f"manifest {context} keys mismatch: missing={sorted(expected - actual)}, "
            f"unknown={sorted(actual - expected)}"
        )


def _validate_evidence_records(
    value: object, context: str, *, evidence_root: Path
) -> None:
    if not isinstance(value, list) or len(value) > MAX_K230_RELEASE_EVIDENCE_FILES:
        raise K230ReleaseManifestError(f"manifest {context} evidence is invalid")
    seen = set()
    for item in value:
        record = _require_dict(item, f"{context}.evidence[]")
        _require_exact_keys(record, {"id", "sha256", "size_bytes"}, context)
        evidence_id = record["id"]
        if (
            not isinstance(evidence_id, str)
            or not evidence_id
            or Path(evidence_id).name != evidence_id
            or evidence_id in seen
            or not _is_sha256(record["sha256"])
            or not isinstance(record["size_bytes"], int)
            or record["size_bytes"] <= 0
            or record["size_bytes"] > MAX_K230_RELEASE_EVIDENCE_BYTES
        ):
            raise K230ReleaseManifestError(f"manifest {context} evidence record is invalid")
        try:
            root = evidence_root.resolve(strict=True)
            evidence_path = (root / evidence_id).resolve(strict=True)
            evidence_path.relative_to(root)
        except (OSError, ValueError) as exc:
            raise K230ReleaseManifestError(
                f"manifest {context} evidence file is missing or escapes its bundle: "
                f"{evidence_id}"
            ) from exc
        digest, size = _sha256_path(
            evidence_path, max_bytes=MAX_K230_RELEASE_EVIDENCE_BYTES
        )
        if digest != record["sha256"] or size != record["size_bytes"]:
            raise K230ReleaseManifestError(
                f"manifest {context} evidence file identity mismatch: {evidence_id}"
            )
        seen.add(evidence_id)
    if [item["id"] for item in value] != sorted(seen):
        raise K230ReleaseManifestError(f"manifest {context} evidence is not sorted")


def verify_k230_release_bundle(
    *,
    image_path: str | Path,
    model: str,
    erase_data: bool,
    manifest_path: str | Path | None = None,
    signature_path: str | Path | None = None,
    rollback_path: str | Path | None = None,
    safety_qualification_path: str | Path | None = None,
    safety_qualification_signature_path: str | Path | None = None,
    safety_public_key_path: str | Path | None = None,
    safety_evidence_root: str | Path | None = None,
    expected_authorization_class: str | None = None,
    protected_live_proof_path: str | Path | None = None,
    protected_live_proof_signature_path: str | Path | None = None,
    protected_live_proof_evidence_root: str | Path | None = None,
    verification_time_utc: int | None = None,
) -> K230ReleaseVerification:
    """Verify a complete signed release bundle without contacting hardware.

    Missing/unsigned manifests, model/donor/profile drift, image or rollback
    tamper, non-canonical slot geometry, and any request to erase persistent
    data all fail closed.  Call this before opening the K230 USB device.
    """

    if erase_data:
        raise K230ReleaseManifestError(
            "signed K230 releases require preserve-data policy; --erase-data "
            "is not release-authorized"
        )
    profile = _profile(model)
    image_path = Path(image_path)
    manifest_path = (
        Path(manifest_path)
        if manifest_path is not None
        else default_k230_release_manifest_path(image_path)
    )
    signature_path = (
        Path(signature_path)
        if signature_path is not None
        else default_k230_release_signature_path(manifest_path)
    )
    manifest, manifest_bytes = _read_manifest(manifest_path)

    # Version dispatch is not a substantive trust claim.  Reject obsolete
    # canonical formats before asking for a signature so a held unsigned v1
    # review artifact gets the actionable "regenerate and re-sign" result.
    # Every model, donor, provenance, geometry, write, and rollback claim stays
    # below detached-signature verification.
    if manifest.get("schema") != K230_RELEASE_MANIFEST_SCHEMA:
        raise K230ReleaseManifestError(
            f"unsupported K230 release manifest schema {manifest.get('schema')!r}; "
            f"expected {K230_RELEASE_MANIFEST_SCHEMA!r} (regenerate and re-sign)"
        )
    try:
        signature_size = signature_path.stat().st_size
    except OSError as exc:
        raise K230ReleaseManifestError(
            f"detached K230 release signature is required: {signature_path} ({exc})"
        ) from exc
    if signature_size != 64 or signature_size > MAX_K230_RELEASE_SIGNATURE_BYTES:
        raise K230ReleaseManifestError(
            f"detached K230 release signature must be exactly 64 raw bytes, got "
            f"{signature_size}"
        )
    try:
        signature = signature_path.read_bytes()
    except OSError as exc:
        raise K230ReleaseManifestError(
            f"cannot read detached K230 release signature: {exc}"
        ) from exc
    _verify_pinned_k230_release_signature(
        manifest_bytes=manifest_bytes,
        signature=signature,
    )

    _require_exact_keys(
        manifest,
        {
            "schema",
            "release_phase",
            "promotion",
            "artifact",
            "target",
            "build_provenance",
            "generation",
            "donor",
            "geometry",
            "persistent_data",
            "execution",
            "writes",
            "mutation_slots",
            "rollback",
            "proof",
            "production_safety",
            "release_signature",
        },
        "root",
    )

    artifact = _require_dict(manifest["artifact"], "artifact")
    release_phase = manifest["release_phase"]
    promotion = manifest["promotion"]
    target = _require_dict(manifest["target"], "target")
    build_provenance = _require_dict(
        manifest["build_provenance"], "build_provenance"
    )
    generation = _require_dict(manifest["generation"], "generation")
    donor = _require_dict(manifest["donor"], "donor")
    geometry = _require_dict(manifest["geometry"], "geometry")
    persistent = _require_dict(manifest["persistent_data"], "persistent_data")
    execution = _require_dict(manifest["execution"], "execution")
    rollback = _require_dict(manifest["rollback"], "rollback")
    proof = _require_dict(manifest["proof"], "proof")
    production_safety = _require_dict(
        manifest["production_safety"], "production_safety"
    )
    release_signature = _require_dict(
        manifest["release_signature"], "release_signature"
    )

    _require_exact_keys(
        artifact,
        {
            "filename",
            "format",
            "image_sha256",
            "size_bytes",
            "image_info",
            "chip_info",
            "board_info",
        },
        "artifact",
    )
    _require_exact_keys(
        target,
        {
            "model",
            "display_name",
            "model_profile_revision",
            "installer_fingerprint_profile_revision",
        },
        "target",
    )
    _require_exact_keys(
        build_provenance,
        {"source", "builder", "image_tool", "container"},
        "build_provenance",
    )
    source_provenance = _require_dict(
        build_provenance["source"], "build_provenance.source"
    )
    builder_provenance = _require_dict(
        build_provenance["builder"], "build_provenance.builder"
    )
    image_tool_provenance = _require_dict(
        build_provenance["image_tool"], "build_provenance.image_tool"
    )
    container_provenance = _require_dict(
        build_provenance["container"], "build_provenance.container"
    )
    _require_exact_keys(
        source_provenance,
        {"revision", "clean_tree"},
        "build_provenance.source",
    )
    _require_exact_keys(
        builder_provenance,
        {"id", "sha256"},
        "build_provenance.builder",
    )
    _require_exact_keys(
        image_tool_provenance,
        {"id", "sha256"},
        "build_provenance.image_tool",
    )
    _require_exact_keys(
        container_provenance,
        {"image", "digest"},
        "build_provenance.container",
    )
    _require_exact_keys(
        generation,
        {
            "release",
            "ordering_scope",
            "semantics",
            "device_counter_backend",
            "device_counter_enforced",
            "anti_rollback_authorized",
            "downgrade_policy",
        },
        "generation",
    )
    _require_exact_keys(
        donor, {"revision", "sha256", "description", "bytes_embedded"}, "donor"
    )
    _require_exact_keys(
        geometry,
        {"medium", "capacity_bytes", "block_size_bytes", "erase_size_bytes"},
        "geometry",
    )
    _require_exact_keys(persistent, {"policy", "offset", "size"}, "persistent_data")
    _require_exact_keys(
        execution,
        {
            "profile",
            "model",
            "destructive_order",
            "write_order",
            "readback",
            "active_slot_disturbance_gate",
            "selector_commit",
            "automatic_fallback_proven",
            "live_power_loss_atomicity_proven",
        },
        "execution",
    )
    execution_readback = _require_dict(execution["readback"], "execution.readback")
    _require_exact_keys(
        execution_readback,
        {"required", "comparison", "maximum_request_bytes"},
        "execution.readback",
    )
    _require_exact_keys(
        rollback,
        {
            "filename",
            "format",
            "sha256",
            "size_bytes",
            "identity",
            "proof_level",
            "verified_donor_exact_slots",
            "evidence",
        },
        "rollback",
    )
    _require_exact_keys(
        proof, {"level", "evidence", "typed_live_proof"}, "proof"
    )
    _require_exact_keys(
        release_signature,
        {
            "algorithm",
            "required",
            "trust_anchor",
            "key_id",
            "environment_override_policy",
            "detached",
        },
        "release_signature",
    )

    authorizes_device_contact = verification_time_utc is None
    actual_verification_time_utc = (
        int(time.time()) if verification_time_utc is None else verification_time_utc
    )
    (
        verified_production_safety,
        safety_verification,
        safety_public_key,
    ) = _verify_nano3_safety_bundle(
        model=profile.model,
        model_profile_revision=profile.model_profile_revision,
        qualification_path=safety_qualification_path,
        qualification_signature_path=safety_qualification_signature_path,
        safety_public_key_path=safety_public_key_path,
        safety_evidence_root=safety_evidence_root,
        authorization_class=expected_authorization_class,
        verification_time_utc=actual_verification_time_utc,
    )
    expected_target = {
        "model": profile.model,
        "display_name": profile.display_name,
        "model_profile_revision": profile.model_profile_revision,
        "installer_fingerprint_profile_revision": profile.fingerprint_profile_revision,
    }
    if target != expected_target:
        raise K230ReleaseManifestError(
            "release manifest model/profile does not match the selected canonical model"
        )
    expected_provenance = _build_provenance_fact(
        K230BuildProvenance(
            source_revision=source_provenance.get("revision"),
            clean_tree=source_provenance.get("clean_tree"),
            builder_id=builder_provenance.get("id"),
            builder_sha256=builder_provenance.get("sha256"),
            image_tool_id=image_tool_provenance.get("id"),
            image_tool_sha256=image_tool_provenance.get("sha256"),
            container_image=container_provenance.get("image"),
            container_digest=container_provenance.get("digest"),
        )
    )
    if build_provenance != expected_provenance:
        raise K230ReleaseManifestError(
            "release manifest build provenance is not canonical"
        )
    if source_provenance["clean_tree"] is not True:
        raise K230ReleaseManifestError(
            "release manifest records a dirty source tree; production authorization refused"
        )
    expected_generation = _generation_fact(
        profile.model,
        profile.model_profile_revision,
        generation.get("release"),
    )
    if generation != expected_generation:
        raise K230ReleaseManifestError(
            "release generation/counter semantics mismatch"
        )
    expected_donor = {
        "revision": profile.donor_revision,
        "sha256": profile.donor_sha256,
        "description": profile.donor_description,
        "bytes_embedded": False,
    }
    if donor != expected_donor:
        raise K230ReleaseManifestError(
            "release manifest donor identity does not match the pinned fingerprint donor"
        )
    expected_geometry = {
        "medium": "spi-nand",
        "capacity_bytes": profile.capacity,
        "block_size_bytes": profile.block_size,
        "erase_size_bytes": profile.erase_size,
    }
    if geometry != expected_geometry:
        raise K230ReleaseManifestError("release manifest NAND geometry mismatch")
    expected_persistent = {
        "policy": K230_PRESERVE_DATA_POLICY,
        "offset": profile.data_offset,
        "size": profile.data_size,
    }
    if persistent != expected_persistent:
        raise K230ReleaseManifestError(
            "release manifest persistent-data policy/geometry mismatch"
        )
    if release_signature != {
        "algorithm": K230_RELEASE_SIGNATURE_ALGORITHM,
        "required": True,
        "trust_anchor": K230_RELEASE_TRUST_ANCHOR,
        "key_id": K230_RELEASE_KEY_ID,
        "environment_override_policy": K230_RELEASE_ENVIRONMENT_OVERRIDE_POLICY,
        "detached": True,
    }:
        raise K230ReleaseManifestError("release signature contract mismatch")
    if proof.get("level") not in K230_PROOF_LEVELS:
        raise K230ReleaseManifestError("release manifest proof level is not admitted")
    if release_phase not in K230_RELEASE_PHASES:
        raise K230ReleaseManifestError("release manifest phase is not admitted")
    if rollback.get("proof_level") not in K230_ROLLBACK_PROOF_LEVELS:
        raise K230ReleaseManifestError("rollback proof level is not admitted")
    _validate_evidence_records(
        proof.get("evidence"), "proof", evidence_root=manifest_path.parent
    )
    _validate_evidence_records(
        rollback.get("evidence"), "rollback", evidence_root=manifest_path.parent
    )
    if not proof.get("evidence"):
        raise K230ReleaseManifestError(
            "schema-v5 destructive admission requires release proof evidence"
        )
    if release_phase == K230_RELEASE_PHASE_FIRST_DEPLOYMENT:
        if proof.get("level") != K230_FIRST_DEPLOYMENT_PROOF_LEVEL:
            raise K230ReleaseManifestError(
                "first deployment has the wrong safety-permit proof level"
            )
        if proof.get("typed_live_proof") is not None:
            raise K230ReleaseManifestError(
                "first deployment cannot claim typed live proof"
            )
        if promotion is not None:
            raise K230ReleaseManifestError(
                "first-deployment release cannot claim a production promotion"
            )
    else:
        if proof.get("level") != "bench-stock-hashing-observed":
            raise K230ReleaseManifestError(
                "production promotion requires exact bench-stock-hashing-observed proof"
            )
        if not isinstance(proof.get("typed_live_proof"), dict):
            raise K230ReleaseManifestError(
                "production promotion requires a typed protected live proof"
            )
        if not isinstance(promotion, dict):
            raise K230ReleaseManifestError(
                "production release requires an exact predecessor promotion"
            )
    if rollback.get("proof_level") != "bench-factory-restore-boot-observed":
        raise K230ReleaseManifestError(
            "schema-v5 destructive admission requires observed factory restore proof"
        )
    if not rollback.get("evidence"):
        raise K230ReleaseManifestError(
            "schema-v5 destructive admission requires rollback proof evidence"
        )

    image_sha256, image_size = _sha256_path(
        image_path, max_bytes=profile.capacity * 2
    )
    image = _load_verified_kdimg(image_path)
    image_parts = _validate_kdimg_slots(image, profile, label="release image")
    expected_execution = k230_execution_fact(profile.model, image_parts.values())
    if execution != expected_execution:
        raise K230ReleaseManifestError(
            "release manifest execution profile/order/read-back contract mismatch"
        )
    if (
        artifact["filename"] != image_path.name
        or artifact["image_sha256"] != image_sha256
        or artifact["size_bytes"] != image_size
        or artifact["format"] != (
            "kdimg-v2" if image.version == 2 else f"kdimg-v{image.version}"
        )
        or artifact["image_info"] != image.image_info
        or artifact["chip_info"] != image.chip_info
        or artifact["board_info"] != image.board_info
    ):
        raise K230ReleaseManifestError("release image identity does not match manifest")

    writes = manifest["writes"]
    mutation_slots = manifest["mutation_slots"]
    if not isinstance(writes, list) or not isinstance(mutation_slots, list):
        raise K230ReleaseManifestError("manifest writes/mutation_slots must be arrays")
    if not writes or not mutation_slots or len(mutation_slots) != len(set(mutation_slots)):
        raise K230ReleaseManifestError("manifest mutation slot set is empty or duplicated")
    canonical = _slot_index(profile)
    expected_write_names = [
        slot.name for slot in profile.slots if slot.name in image_parts
    ]
    observed_write_names = []
    observed_mutations = []
    writes_by_name = {}
    write_keys = {
        "name",
        "logical_part",
        "offset",
        "size",
        "erase_size",
        "content_size",
        "payload_sha256",
        "padded_write_sha256",
        "donor_slot_sha256",
        "source",
    }
    for fact_value in writes:
        fact = _require_dict(fact_value, "writes[]")
        _require_exact_keys(fact, write_keys, "writes[]")
        name = fact.get("name")
        if not isinstance(name, str) or name in writes_by_name or name not in canonical:
            raise K230ReleaseManifestError("manifest write slot name is invalid or duplicated")
        part = image_parts.get(name)
        if part is None:
            raise K230ReleaseManifestError(
                f"manifest write {name!r} is absent from release image"
            )
        slot = canonical[name]
        padded_sha256 = hashlib.sha256(image.read_part_data(part)).hexdigest()
        if (
            fact["logical_part"] != slot.logical_part
            or fact["offset"] != slot.offset
            or fact["size"] != slot.size
            or fact["erase_size"] != slot.erase_size
            or fact["content_size"] != part.content_size
            or fact["payload_sha256"] != part.content_sha256.hex()
            or fact["padded_write_sha256"] != padded_sha256
            or not _is_sha256(fact["donor_slot_sha256"])
            or fact["source"] not in {"dcent-mutation", "pinned-donor-identical"}
        ):
            raise K230ReleaseManifestError(
                f"manifest write facts for slot {name!r} do not match the KDIMG/profile"
            )
        is_mutation = padded_sha256 != fact["donor_slot_sha256"]
        if is_mutation != (fact["source"] == "dcent-mutation"):
            raise K230ReleaseManifestError(
                f"manifest donor/mutation classification is inconsistent for {name!r}"
            )
        if is_mutation:
            observed_mutations.append(name)
        observed_write_names.append(name)
        writes_by_name[name] = fact
    if observed_write_names != expected_write_names:
        raise K230ReleaseManifestError("manifest write set/order does not match the KDIMG")
    if mutation_slots != observed_mutations:
        raise K230ReleaseManifestError(
            "manifest mutation_slots does not exactly match donor-diff classifications"
        )
    verified_production_safety["runtime_attestation"] = _protected_runtime_fact(
        image_sha256=image_sha256,
        image=image,
        writes=writes,
        source_revision=source_provenance["revision"],
    )
    verified_rollback_input_path = (
        Path(rollback_path)
        if rollback_path is not None
        else manifest_path.parent / str(rollback.get("filename", ""))
    )
    live_proof_id = None
    live_proof_sha256 = None
    live_proof_signature_sha256 = None
    live_proof_unit_asset_id = None
    promotion_scope = None
    predecessor_manifest_sha256 = None
    predecessor_deployment_permit_sha256 = None
    promotion_operation_nonce = None
    if release_phase == K230_RELEASE_PHASE_PRODUCTION:
        signed_promotion = _require_dict(promotion, "promotion")
        _require_exact_keys(
            signed_promotion,
            {
                "scope",
                "predecessor_manifest",
                "predecessor_signature",
                "deployment_permit",
            },
            "promotion",
        )
        predecessor_manifest = _require_dict(
            signed_promotion["predecessor_manifest"],
            "promotion.predecessor_manifest",
        )
        predecessor_signature = _require_dict(
            signed_promotion["predecessor_signature"],
            "promotion.predecessor_signature",
        )
        predecessor_permit_fact = _require_dict(
            signed_promotion["deployment_permit"],
            "promotion.deployment_permit",
        )
        promotion_ids = {
            "predecessor manifest": predecessor_manifest.get("id"),
            "predecessor signature": predecessor_signature.get("id"),
            "deployment permit": predecessor_permit_fact.get("id"),
            "deployment permit signature": predecessor_permit_fact.get(
                "signature_id"
            ),
        }
        for label, value in promotion_ids.items():
            if (
                not isinstance(value, str)
                or not value
                or Path(value).name != value
            ):
                raise K230ReleaseManifestError(
                    f"promotion {label} ID is not a bundle basename"
                )
        recomputed_promotion, predecessor_permit = _promotion_predecessor_fact(
            image_path=image_path,
            rollback_path=verified_rollback_input_path,
            model=model,
            release_generation=generation["release"],
            predecessor_manifest_path=(
                manifest_path.parent / promotion_ids["predecessor manifest"]
            ),
            predecessor_signature_path=(
                manifest_path.parent / promotion_ids["predecessor signature"]
            ),
            predecessor_deployment_permit_path=(
                manifest_path.parent / promotion_ids["deployment permit"]
            ),
            predecessor_deployment_permit_signature_path=(
                manifest_path.parent
                / promotion_ids["deployment permit signature"]
            ),
            safety_qualification_path=safety_qualification_path,
            safety_qualification_signature_path=(
                safety_qualification_signature_path
            ),
            safety_public_key_path=safety_public_key_path,
            safety_evidence_root=safety_evidence_root,
            authorization_class=expected_authorization_class,
            safety_verification=safety_verification,
            safety_public_key=safety_public_key,
            verification_time_utc=actual_verification_time_utc,
        )
        if signed_promotion != recomputed_promotion:
            raise K230ReleaseManifestError(
                "signed production promotion does not match its verified predecessor"
            )
        permit = predecessor_permit.permit
        typed_live_proof = _require_dict(
            proof["typed_live_proof"], "proof.typed_live_proof"
        )
        _require_exact_keys(
            typed_live_proof,
            {
                "record",
                "safety_signature",
                "scope",
                "proof",
                "accepted_share_delta",
                "observation_duration_s",
                "evidence_total_bytes",
                "evidence_files_verified",
                "verification_policy",
            },
            "proof.typed_live_proof",
        )
        live_record = _require_dict(
            typed_live_proof["record"], "proof.typed_live_proof.record"
        )
        live_signature = _require_dict(
            typed_live_proof["safety_signature"],
            "proof.typed_live_proof.safety_signature",
        )
        live_observations = _require_dict(
            typed_live_proof["proof"], "proof.typed_live_proof.proof"
        )
        _require_dict(
            live_observations.get("bindings"),
            "proof.typed_live_proof.proof.bindings",
        )
        _require_dict(
            live_observations.get("boot"),
            "proof.typed_live_proof.proof.boot",
        )
        live_proof_id = live_record.get("id")
        if (
            not isinstance(live_proof_id, str)
            or not live_proof_id
            or Path(live_proof_id).name != live_proof_id
        ):
            raise K230ReleaseManifestError(
                "typed protected live-proof record ID is not a bundle basename"
            )
        bundled_live_proof_path = manifest_path.parent / live_proof_id
        live_signature_id = live_signature.get("id")
        if (
            not isinstance(live_signature_id, str)
            or not live_signature_id
            or Path(live_signature_id).name != live_signature_id
        ):
            raise K230ReleaseManifestError(
                "typed protected live-proof safety signature ID is not a bundle basename"
            )
        bundled_live_proof_signature_path = (
            manifest_path.parent / live_signature_id
        )
        if protected_live_proof_path is not None:
            try:
                supplied_live_proof_path = Path(protected_live_proof_path).resolve(
                    strict=True
                )
                expected_live_proof_path = bundled_live_proof_path.resolve(strict=True)
            except OSError as exc:
                raise K230ReleaseManifestError(
                    f"typed protected live-proof path cannot be resolved: {exc}"
                ) from exc
            if supplied_live_proof_path != expected_live_proof_path:
                raise K230ReleaseManifestError(
                    "typed protected live proof must be the signed bundle sibling"
                )
        if protected_live_proof_signature_path is not None:
            try:
                supplied_live_signature_path = Path(
                    protected_live_proof_signature_path
                ).resolve(strict=True)
                expected_live_signature_path = (
                    bundled_live_proof_signature_path.resolve(strict=True)
                )
            except OSError as exc:
                raise K230ReleaseManifestError(
                    f"typed protected live-proof signature path cannot be resolved: {exc}"
                ) from exc
            if supplied_live_signature_path != expected_live_signature_path:
                raise K230ReleaseManifestError(
                    "typed protected live-proof signature must be the signed bundle sibling"
                )
        live_evidence_root = (
            Path(protected_live_proof_evidence_root)
            if protected_live_proof_evidence_root is not None
            else manifest_path.parent
        )
        recomputed_live_proof = _protected_live_proof_fact(
            record_path=bundled_live_proof_path,
            signature_path=bundled_live_proof_signature_path,
            evidence_root=live_evidence_root,
            image_sha256=image_sha256,
            safety_verification=safety_verification,
            safety_public_key=safety_public_key,
            expected_candidate_manifest_sha256=(
                predecessor_permit.permit.release.manifest_sha256
            ),
            expected_candidate_release_generation=(
                recomputed_promotion["predecessor_manifest"][
                    "release_generation"
                ]
            ),
            expected_candidate_release_phase=(
                recomputed_promotion["predecessor_manifest"]["release_phase"]
            ),
            expected_deployment_permit_id=permit.permit_id,
            expected_deployment_permit_sha256=(
                predecessor_permit.permit_sha256
            ),
            expected_capture_challenge=permit.operation_nonce,
            expected_unit_asset_id=permit.target.unit_asset_id,
            expected_kernel_release=(
                _NANO3_PROTECTED_RUNTIME_PROFILES[image_sha256]["kernel_release"]
            ),
            expected_rootfs_slot=(
                _NANO3_PROTECTED_RUNTIME_PROFILES[image_sha256]["rootfs_slot"]
            ),
            verification_time_utc=actual_verification_time_utc,
        )
        if typed_live_proof != recomputed_live_proof:
            raise K230ReleaseManifestError(
                "signed typed protected live proof does not match re-hashed evidence"
            )
        live_proof_sha256 = recomputed_live_proof["record"]["sha256"]
        boot_observed_at = recomputed_live_proof["proof"]["boot"][
            "observed_at_utc"
        ]
        if not (
            permit.validity.issued_at_utc
            <= boot_observed_at
            < permit.validity.expires_at_utc
        ):
            raise K230ReleaseManifestError(
                "protected live proof boot is outside the predecessor permit window"
            )
        live_proof_signature_sha256 = recomputed_live_proof[
            "safety_signature"
        ]["sha256"]
        live_proof_unit_asset_id = permit.target.unit_asset_id
        promotion_scope = recomputed_promotion["scope"]
        predecessor_manifest_sha256 = recomputed_promotion[
            "predecessor_manifest"
        ]["sha256"]
        predecessor_deployment_permit_sha256 = (
            predecessor_permit.permit_sha256
        )
        promotion_operation_nonce = permit.operation_nonce
    if production_safety != verified_production_safety:
        raise K230ReleaseManifestError(
            "release manifest production_safety fact does not match the "
            "separately signed qualification, reviewed runtime, and re-hashed evidence"
        )

    rollback_path = verified_rollback_input_path
    rollback_sha256, rollback_size = _sha256_path(
        rollback_path, max_bytes=profile.capacity * 2
    )
    rollback_image = _load_verified_kdimg(rollback_path)
    rollback_parts = _validate_kdimg_slots(
        rollback_image, profile, label="rollback image"
    )
    if (
        rollback["filename"] != rollback_path.name
        or rollback["format"] != "kdimg"
        or rollback["sha256"] != rollback_sha256
        or rollback["size_bytes"] != rollback_size
        or rollback["identity"]
        != f"{profile.model}/{profile.donor_revision}/stock-restore"
        or rollback["verified_donor_exact_slots"] != mutation_slots
    ):
        raise K230ReleaseManifestError("rollback artifact identity/proof mismatch")
    for name in mutation_slots:
        rollback_part = rollback_parts.get(name)
        if rollback_part is None:
            raise K230ReleaseManifestError(
                f"rollback image does not cover mutated slot {name!r}"
            )
        restored_sha256 = hashlib.sha256(
            rollback_image.read_part_data(rollback_part)
        ).hexdigest()
        if restored_sha256 != writes_by_name[name]["donor_slot_sha256"]:
            raise K230ReleaseManifestError(
                f"rollback slot {name!r} does not restore the donor bytes"
            )

    try:
        verified_rollback_path = rollback_path.resolve(strict=True)
    except OSError as exc:
        raise K230ReleaseManifestError(
            f"rollback artifact path cannot be resolved after verification: {exc}"
        ) from exc

    return K230ReleaseVerification(
        model=profile.model,
        model_profile_revision=profile.model_profile_revision,
        fingerprint_profile_revision=profile.fingerprint_profile_revision,
        donor_revision=profile.donor_revision,
        image_sha256=image_sha256,
        manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        rollback_sha256=rollback_sha256,
        rollback_path=verified_rollback_path,
        rollback_size_bytes=rollback_size,
        release_generation=generation["release"],
        mutation_slots=tuple(mutation_slots),
        persistent_data_policy=K230_PRESERVE_DATA_POLICY,
        proof_level=proof["level"],
        release_phase=release_phase,
        live_proof_id=live_proof_id,
        live_proof_sha256=live_proof_sha256,
        live_proof_signature_sha256=live_proof_signature_sha256,
        live_proof_unit_asset_id=live_proof_unit_asset_id,
        promotion_scope=promotion_scope,
        predecessor_manifest_sha256=predecessor_manifest_sha256,
        predecessor_deployment_permit_sha256=(
            predecessor_deployment_permit_sha256
        ),
        promotion_operation_nonce=promotion_operation_nonce,
        execution_profile=execution["profile"],
        authorization_class=safety_verification.scope,
        qualification_record_id=(
            safety_verification.qualification.record_id
        ),
        qualification_record_sha256=safety_verification.record_sha256,
        safety_trust_anchor_id=(
            safety_verification.qualification.safety_approval.trust_anchor_id
        ),
        safety_public_key_sha256=(
            safety_verification.safety_public_key_sha256
        ),
        safety_public_key=safety_public_key,
        safety_verification_time_utc=actual_verification_time_utc,
        hardware_revision=safety_verification.qualification.target.hardware_revision,
        fixture_asset_id=(
            safety_verification.qualification.power_chain.fixture.asset_id
        ),
        charger_asset_id=(
            safety_verification.qualification.power_chain.charger.asset_id
        ),
        cable_asset_id=(
            safety_verification.qualification.power_chain.output_cable.asset_id
        ),
        authorizes_device_contact=authorizes_device_contact,
    )


__all__ = [
    "K230_RELEASE_MANIFEST_SCHEMA",
    "K230_RELEASE_SIGNATURE_ALGORITHM",
    "K230_RELEASE_TRUST_ANCHOR",
    "K230_RELEASE_PUBLIC_KEY_HEX",
    "K230_RELEASE_KEY_ID",
    "K230_NANO3_SAFETY_PUBLIC_KEY_HEX",
    "K230_NANO3_SAFETY_KEY_ID",
    "K230_RELEASE_ENVIRONMENT_OVERRIDE_POLICY",
    "K230_PRESERVE_DATA_POLICY",
    "K230_GENERATION_SEMANTICS",
    "K230_GENERATION_COUNTER_BACKEND",
    "K230_GENERATION_DOWNGRADE_POLICY",
    "K230_RELEASE_PHASE_FIRST_DEPLOYMENT",
    "K230_RELEASE_PHASE_PRODUCTION",
    "K230_RELEASE_PHASES",
    "K230_PROMOTION_SCOPE_EXACT_UNIT",
    "K230_FIRST_DEPLOYMENT_PROOF_LEVEL",
    "K230_LIVE_PROOF_SIGNATURE_BYTES",
    "K230_PROTECTED_PROOF_MINIMUM_OBSERVATION_SECONDS",
    "K230_PROTECTED_PROOF_MAXIMUM_OBSERVATION_SECONDS",
    "K230_PROOF_LEVELS",
    "K230_ROLLBACK_PROOF_LEVELS",
    "K230_AVALONQ_PLACEHOLDER_SCHEMA",
    "K230_RELEASE_PLACEHOLDER_PROFILES",
    "K230_RELEASE_PROFILES",
    "K230ReleaseManifestError",
    "K230ReleaseSlot",
    "K230ReleaseProfile",
    "K230ReleaseVerification",
    "K230BuildProvenance",
    "default_k230_release_manifest_path",
    "default_k230_release_signature_path",
    "canonical_k230_release_manifest_bytes",
    "build_k230_release_manifest",
    "verify_k230_release_bundle",
]
