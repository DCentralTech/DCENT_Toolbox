# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only verifier for held AM2/Xilinx vendor update capsules.

This module turns the S17/T17 and S19-family VNish/Anthill OTA archives into
machine-readable evidence.  It deliberately does *not* execute vendor shell,
extract files to disk, contact a miner, or authorize a DCENT_OS install.

Two envelope generations are present in the held corpus:

* legacy S17/T17: ``cert.pem`` signs ``fw.tar.gz``;
  ``cert.pem.sig`` links it to the caller-supplied ``/etc/vnish.pem`` root;
* modern XIL: ``sign-public.pem`` signs ``fw.tar.gz``;
  ``sign-public.pem.sig`` links it to the caller-supplied
  ``/etc/keys/master-public.pem`` root.

The outer ``runme.sh.sig`` is verified by that root key before the bootstrap
runs.  In the legacy held packages the root and ``cert.pem`` bytes happen to
be identical; the analyzer does not generalize that coincidence.

Both use RSA PKCS#1 v1.5 with SHA-256.  The nested writer is recognized only
by a SHA-256 allow-list derived from raw held scripts.  Unknown writer bytes
remain inspectable but cannot acquire a storage-semantics verdict.  Even a
fully verified vendor capsule proves only how that vendor replaces its own
rootfs; it does not prove that a substituted DCENT_OS payload is compatible,
signed, bootable, or authorized for persistent installation.

The separate XIL SD ``update.image.gz`` container is intentionally out of
scope.  Nothing in this analyzer implies that its custom framing, transform,
or detached-signature contract is understood.
"""

from __future__ import annotations

import hashlib
import io
import os
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path, PurePosixPath
import tarfile
from typing import Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

__all__ = [
    "Am2CapsuleError",
    "Am2WriterCapability",
    "Am2WriterEvidenceState",
    "Am2StorageWrite",
    "Am2StateMigration",
    "Am2VendorCapsuleAnalysis",
    "KNOWN_AM2_WRITER_SHA256",
    "AM2_WRITER_CAPABILITIES",
    "analyze_am2_vendor_capsule",
]

MAX_CAPSULE_BYTES = 128 * 1024 * 1024
MAX_KEY_BYTES = 64 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_DECLARED_BYTES = 192 * 1024 * 1024
MAX_MEMBERS = 128


class Am2CapsuleError(ValueError):
    """Raised when an archive is unsafe, ambiguous, or structurally invalid."""


class Am2WriterEvidenceState(Enum):
    """Maximum evidence state conferred by one exact writer digest."""

    ExactDigestWriterProfileObserved = "exact-digest-writer-profile-observed"
    ExactDigestSerialMigrationObserved = "exact-digest-serial-migration-observed"


@dataclass(frozen=True)
class Am2WriterCapability:
    """Non-authorizing source capability for one exact held writer digest."""

    writer_sha256: str
    profile_id: str
    evidence_state: Am2WriterEvidenceState
    migration_observed: bool
    host_analysis_authorized: bool
    standalone_trust_authorized: bool
    physical_identity_authorized: bool
    device_contact_authorized: bool
    writer_execution_authorized: bool
    persistent_install_authorized: bool
    dcent_payload_substitution_authorized: bool


@dataclass(frozen=True)
class Am2StorageWrite:
    device: str
    offset: str
    erase_blocks: str
    payload: str
    condition: str
    effective_for_held_members: bool


@dataclass(frozen=True)
class Am2StateMigration:
    source: str
    destination: str
    condition: str
    scope: str


@dataclass(frozen=True)
class _WriterProfile:
    profile_id: str
    writes: tuple[Am2StorageWrite, ...]
    migrations: tuple[Am2StateMigration, ...]
    required_helpers: tuple[str, ...]
    notes: tuple[str, ...]


@dataclass(frozen=True)
class Am2VendorCapsuleAnalysis:
    capsule_path: str
    capsule_sha256: str
    capsule_bytes: int
    envelope: str
    outer_members: tuple[str, ...]
    nested_members: tuple[str, ...]
    signer_member: str
    signer_pem_sha256: str
    signer_spki_sha256: str
    trusted_root_pem_sha256: str
    trusted_root_spki_sha256: str
    signer_chain_state: str
    payload_signature_state: str
    bootstrap_signature_state: str
    nested_checksum_state: str
    writer_member: str
    writer_sha256: str
    writer_profile: str
    rootfs_member: str
    rootfs_container: str
    storage_writes: tuple[Am2StorageWrite, ...]
    migrations: tuple[Am2StateMigration, ...]
    required_helpers: tuple[str, ...]
    transform_semantics: str
    evidence: tuple[str, ...]
    blockers: tuple[str, ...]
    vendor_capsule_contract_proven: bool
    dcent_persistent_install_authorized: bool = False
    execution_state: str = "not_started"
    device_contact: str = "none"
    proof_scope: str = "local-vendor-capsule-analysis"

    def to_dict(self) -> dict:
        return asdict(self)


def _write(
    device: str,
    offset: str,
    erase_blocks: str,
    payload: str,
    condition: str,
) -> Am2StorageWrite:
    # effective_for_held_members is filled after the nested archive is read.
    return Am2StorageWrite(device, offset, erase_blocks, payload, condition, False)


_LEGACY_WRITES = (
    _write("/dev/mtd0", "0x0", "0x40", "BOOT.bin", "member BOOT.bin exists"),
    _write(
        "/dev/mtd0",
        "0x1A00000",
        "0x1",
        "devicetree.dtb",
        "member devicetree.dtb exists",
    ),
    _write("/dev/mtd0", "0x2000000", "0x40", "uImage", "member uImage exists"),
    _write(
        "/dev/mtd1",
        "0x0",
        "0x100",
        "uramdisk.image.gz",
        "member uramdisk.image.gz exists",
    ),
    _write(
        "/dev/mtd4",
        "0x0",
        "0x100",
        "uramdisk.image.gz",
        "member uramdisk.image.gz and /dev/mtd4 exist",
    ),
)

_LEGACY_PROFILE = _WriterProfile(
    profile_id="legacy-am2-conditional-mtd0-rootfs-mirror",
    writes=_LEGACY_WRITES,
    migrations=(),
    required_helpers=("flash_erase", "nandwrite", "rm", "sync"),
    notes=(
        "The held S17/T17 v2.0.4 nested archives contain only runme.sh and "
        "uramdisk.image.gz, so their effective writes are mtd1 plus conditional mtd4.",
        "mtd0 BOOT/DTB/kernel writes exist in the generic writer but activate only "
        "when the corresponding member is present.",
    ),
)

_FULL_PROFILE = _WriterProfile(
    profile_id="am2-conditional-mtd0-rootfs-mirror-plus-config-cleanup",
    writes=_LEGACY_WRITES,
    migrations=(),
    required_helpers=("md5sum", "flash_erase", "nandwrite", "rm", "tar", "sync"),
    notes=(
        "Newer S17/T17-family writer retains the same conditional MTD layout and "
        "adds checksum/config/optional Anthill handling.",
    ),
)

_XIL_PROFILE = _WriterProfile(
    profile_id="xil-nand-rootfs-mtd1-stock-serial-migration",
    writes=(
        _write(
            "/dev/mtd1",
            "0x0",
            "0x100",
            "uramdisk.image.gz",
            "member uramdisk.image.gz exists",
        ),
    ),
    migrations=(
        Am2StateMigration(
            source="ubi4_0:/sn (attached from MTD number 2)",
            destination="/config/serial",
            condition="ubiattach/mount succeeds and /tmp/stock-config/sn exists",
            scope="serial-number-only",
        ),
    ),
    required_helpers=(
        "awk",
        "tr",
        "md5sum",
        "flash_erase",
        "nandwrite",
        "ubiattach",
        "mount",
        "cp",
        "umount",
        "ubidetach",
        "sync",
    ),
    notes=(
        "The writer checks /etc/fw-info platform=xil and install_type=nand when present.",
        "It migrates only the stock serial number; it does not copy /overlay, /data, "
        "pool configuration, credentials, calibration, or arbitrary UBI contents.",
    ),
)

# Exact nested writer bytes observed in held raw archives/extractions.  A script
# with merely similar shell text is intentionally not promoted to a known
# storage contract.
KNOWN_AM2_WRITER_SHA256: dict[str, _WriterProfile] = {
    # Antminer-S17-awesome-incl-license-2.0.4.tar.gz
    "f3717784caff75065b75aeefc4b9610ba4f79de5351f40cd557e9c3ae040aa9c": _LEGACY_PROFILE,
    # Antminer-T17-awesome-incl-license-2.0.4.tar.gz (one-byte layout delta)
    "d04ba8e4bf33a3130b1a2a61ae45683b94fbe9d6d30da113de8f61042fa08dca": _LEGACY_PROFILE,
    # awesome 3.0.5 S17/T17-family extraction
    "da697a742523c40ac614a130129346e2962cb5490fb0fc2fc4e9816763842920": _FULL_PROFILE,
    # awesome-s19-xil-nand-v1.2.6-update.tar.gz; shared by held XIL variants
    "c658623bf01fd172d9726d15b5d3810b88383c6653a7164c915104f00234fd63": _XIL_PROFILE,
}


# Exhaustive capability ceiling for the exact digest registry above.  Digest
# recognition permits immutable-byte host analysis only.  It is deliberately
# separate from capsule signature verification and from every device-facing
# execution or installation decision.
AM2_WRITER_CAPABILITIES: tuple[Am2WriterCapability, ...] = (
    Am2WriterCapability(
        writer_sha256="f3717784caff75065b75aeefc4b9610ba4f79de5351f40cd557e9c3ae040aa9c",
        profile_id="legacy-am2-conditional-mtd0-rootfs-mirror",
        evidence_state=Am2WriterEvidenceState.ExactDigestWriterProfileObserved,
        migration_observed=False,
        host_analysis_authorized=True,
        standalone_trust_authorized=False,
        physical_identity_authorized=False,
        device_contact_authorized=False,
        writer_execution_authorized=False,
        persistent_install_authorized=False,
        dcent_payload_substitution_authorized=False,
    ),
    Am2WriterCapability(
        writer_sha256="d04ba8e4bf33a3130b1a2a61ae45683b94fbe9d6d30da113de8f61042fa08dca",
        profile_id="legacy-am2-conditional-mtd0-rootfs-mirror",
        evidence_state=Am2WriterEvidenceState.ExactDigestWriterProfileObserved,
        migration_observed=False,
        host_analysis_authorized=True,
        standalone_trust_authorized=False,
        physical_identity_authorized=False,
        device_contact_authorized=False,
        writer_execution_authorized=False,
        persistent_install_authorized=False,
        dcent_payload_substitution_authorized=False,
    ),
    Am2WriterCapability(
        writer_sha256="da697a742523c40ac614a130129346e2962cb5490fb0fc2fc4e9816763842920",
        profile_id="am2-conditional-mtd0-rootfs-mirror-plus-config-cleanup",
        evidence_state=Am2WriterEvidenceState.ExactDigestWriterProfileObserved,
        migration_observed=False,
        host_analysis_authorized=True,
        standalone_trust_authorized=False,
        physical_identity_authorized=False,
        device_contact_authorized=False,
        writer_execution_authorized=False,
        persistent_install_authorized=False,
        dcent_payload_substitution_authorized=False,
    ),
    Am2WriterCapability(
        writer_sha256="c658623bf01fd172d9726d15b5d3810b88383c6653a7164c915104f00234fd63",
        profile_id="xil-nand-rootfs-mtd1-stock-serial-migration",
        evidence_state=Am2WriterEvidenceState.ExactDigestSerialMigrationObserved,
        migration_observed=True,
        host_analysis_authorized=True,
        standalone_trust_authorized=False,
        physical_identity_authorized=False,
        device_contact_authorized=False,
        writer_execution_authorized=False,
        persistent_install_authorized=False,
        dcent_payload_substitution_authorized=False,
    ),
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_bounded_file(path: Path, limit: int, label: str) -> bytes:
    try:
        if path.stat().st_size > limit:
            raise Am2CapsuleError(f"{label} exceeds {limit} byte safety limit")
        with path.open("rb") as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        raise Am2CapsuleError(f"cannot read {label}: {exc}") from exc
    if len(data) > limit:
        raise Am2CapsuleError(f"{label} exceeds {limit} byte safety limit")
    return data


def _load_root(root: Optional[Union[bytes, os.PathLike]]) -> bytes:
    if root is None:
        return b""
    if isinstance(root, bytes):
        if len(root) > MAX_KEY_BYTES:
            raise Am2CapsuleError(f"trusted root exceeds {MAX_KEY_BYTES} byte safety limit")
        return root
    return _read_bounded_file(Path(root), MAX_KEY_BYTES, "trusted root")


def _public_key(pem: bytes) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except (TypeError, ValueError) as exc:
        raise Am2CapsuleError(f"invalid PEM public key: {exc}") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise Am2CapsuleError("AM2 vendor capsule key is not RSA")
    return key


def _spki_sha256(key: rsa.RSAPublicKey) -> str:
    der = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return _sha256(der)


def _verify(key: rsa.RSAPublicKey, signature: bytes, payload: bytes) -> str:
    try:
        key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        return "invalid"
    except (TypeError, ValueError):
        return "invalid"
    return "verified"


def _safe_name(name: str) -> str:
    if not name or "\\" in name:
        raise Am2CapsuleError(f"unsafe tar member name: {name!r}")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise Am2CapsuleError(f"unsafe tar member path: {name!r}")
    clean = path.as_posix()
    while clean.startswith("./"):
        clean = clean[2:]
    if not clean or clean == ".":
        raise Am2CapsuleError(f"ambiguous tar member name: {name!r}")
    return clean


def _read_archive(
    archive: tarfile.TarFile,
    *,
    label: str,
) -> tuple[dict[str, bytes], tuple[str, ...]]:
    members = archive.getmembers()
    if len(members) > MAX_MEMBERS:
        raise Am2CapsuleError(f"{label} has too many members ({len(members)})")
    declared = 0
    files: dict[str, bytes] = {}
    names: list[str] = []
    for member in members:
        name = _safe_name(member.name)
        if name in names:
            raise Am2CapsuleError(f"{label} contains duplicate member {name!r}")
        names.append(name)
        if member.isdir():
            continue
        if not member.isfile():
            raise Am2CapsuleError(f"{label} member {name!r} is not a regular file/directory")
        if member.size < 0 or member.size > MAX_MEMBER_BYTES:
            raise Am2CapsuleError(f"{label} member {name!r} has unsafe size {member.size}")
        declared += member.size
        if declared > MAX_DECLARED_BYTES:
            raise Am2CapsuleError(f"{label} declared content exceeds safety limit")
        stream = archive.extractfile(member)
        if stream is None:
            raise Am2CapsuleError(f"cannot read {label} member {name!r}")
        data = stream.read(MAX_MEMBER_BYTES + 1)
        if len(data) != member.size:
            raise Am2CapsuleError(
                f"{label} member {name!r} size mismatch ({len(data)} != {member.size})"
            )
        files[name] = data
    return files, tuple(names)


def _nested_checksums(files: dict[str, bytes]) -> str:
    manifest = files.get("fw.md5")
    if manifest is None:
        return "not-present"
    try:
        lines = manifest.decode("ascii").splitlines()
    except UnicodeDecodeError:
        return "invalid"
    if not lines:
        return "invalid"
    seen: set[str] = set()
    for line in lines:
        parts = line.strip().split(maxsplit=1)
        if len(parts) != 2 or len(parts[0]) != 32:
            return "invalid"
        expected, raw_name = parts
        name = raw_name.lstrip(" *")
        if name in seen or name not in files:
            return "invalid"
        try:
            int(expected, 16)
        except ValueError:
            return "invalid"
        seen.add(name)
        if hashlib.md5(files[name], usedforsecurity=False).hexdigest() != expected.lower():
            return "invalid"
    return "verified"


def _container_kind(data: bytes) -> str:
    if data.startswith(b"\xd0\x0d\xfe\xed"):
        return "u-boot-fit"
    if data.startswith(b"\x27\x05\x19\x56"):
        return "u-boot-legacy"
    if data.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    return "unknown"


def _effective_writes(
    profile: _WriterProfile,
    nested_files: dict[str, bytes],
) -> tuple[Am2StorageWrite, ...]:
    result: list[Am2StorageWrite] = []
    for write in profile.writes:
        effective = write.payload in nested_files
        result.append(
            Am2StorageWrite(
                device=write.device,
                offset=write.offset,
                erase_blocks=write.erase_blocks,
                payload=write.payload,
                condition=write.condition,
                effective_for_held_members=effective,
            )
        )
    return tuple(result)


def analyze_am2_vendor_capsule(
    capsule_path: Union[str, os.PathLike],
    *,
    trusted_root_pem: Optional[Union[bytes, os.PathLike]] = None,
) -> Am2VendorCapsuleAnalysis:
    """Verify and characterize one vendor AM2 OTA/NAND tar, without executing it.

    ``trusted_root_pem`` must be supplied explicitly to prove the signer link.
    A key merely found inside an extracted vendor rootfs is evidence, not an
    automatically trusted root, so this function never searches for one.
    """

    path = Path(capsule_path)
    if not path.is_file():
        raise Am2CapsuleError(f"capsule is not a file: {path}")
    capsule_bytes = _read_bounded_file(path, MAX_CAPSULE_BYTES, "capsule")
    size = len(capsule_bytes)

    try:
        with tarfile.open(fileobj=io.BytesIO(capsule_bytes), mode="r:*") as outer:
            outer_files, outer_names = _read_archive(outer, label="outer capsule")
    except (OSError, tarfile.TarError) as exc:
        raise Am2CapsuleError(f"invalid outer tar: {exc}") from exc

    signer_member = ""
    signer_sig_member = ""
    if "cert.pem" in outer_files:
        envelope = "legacy-cert-fw-tar"
        signer_member = "cert.pem"
        signer_sig_member = "cert.pem.sig"
    elif "sign-public.pem" in outer_files:
        envelope = "modern-sign-public-fw-tar"
        signer_member = "sign-public.pem"
        signer_sig_member = "sign-public.pem.sig"
    elif set(outer_files) == {"uramdisk.image.gz"}:
        envelope = "unsigned-rootfs-image-only"
    else:
        envelope = "unknown"

    nested_files: dict[str, bytes] = {}
    nested_names: tuple[str, ...] = ()
    fw_bytes = outer_files.get("fw.tar.gz", b"")
    if fw_bytes:
        try:
            with tarfile.open(fileobj=io.BytesIO(fw_bytes), mode="r:*") as nested:
                nested_files, nested_names = _read_archive(nested, label="nested firmware")
        except (OSError, tarfile.TarError) as exc:
            raise Am2CapsuleError(f"invalid nested fw.tar.gz: {exc}") from exc

    signer_pem = outer_files.get(signer_member, b"")
    signer_key: Optional[rsa.RSAPublicKey] = None
    signer_spki = ""
    if signer_pem:
        signer_key = _public_key(signer_pem)
        signer_spki = _spki_sha256(signer_key)

    payload_signature_state = "missing"
    bootstrap_signature_state = "missing"
    if signer_key is not None:
        if fw_bytes and "fw.tar.gz.sig" in outer_files:
            payload_signature_state = _verify(signer_key, outer_files["fw.tar.gz.sig"], fw_bytes)
    if "runme.sh" in outer_files and "runme.sh.sig" in outer_files:
        bootstrap_signature_state = "not-checked"

    root_pem = _load_root(trusted_root_pem)
    root_pem_sha = _sha256(root_pem) if root_pem else ""
    root_spki = ""
    signer_chain_state = "not-checked"
    if root_pem:
        root_key = _public_key(root_pem)
        root_spki = _spki_sha256(root_key)
        if signer_pem and signer_sig_member in outer_files:
            signer_chain_state = _verify(root_key, outer_files[signer_sig_member], signer_pem)
        else:
            signer_chain_state = "missing"
        if "runme.sh" in outer_files and "runme.sh.sig" in outer_files:
            bootstrap_signature_state = _verify(
                root_key, outer_files["runme.sh.sig"], outer_files["runme.sh"]
            )

    writer_member = ""
    if "install.sh" in nested_files:
        writer_member = "install.sh"
    elif "runme.sh" in nested_files:
        writer_member = "runme.sh"
    writer_bytes = nested_files.get(writer_member, b"")
    writer_sha = _sha256(writer_bytes) if writer_bytes else ""
    profile = KNOWN_AM2_WRITER_SHA256.get(writer_sha)
    checksum_state = _nested_checksums(nested_files) if nested_files else "not-present"

    rootfs_member = (
        "uramdisk.image.gz" if "uramdisk.image.gz" in (nested_files or outer_files) else ""
    )
    rootfs_data = (nested_files or outer_files).get(rootfs_member, b"")
    rootfs_container = _container_kind(rootfs_data) if rootfs_data else "missing"

    blockers: list[str] = []
    if envelope == "unsigned-rootfs-image-only":
        blockers.append(
            "rootfs-only NAND tar has no updater, target identity gate, signature envelope, or writer"
        )
    elif envelope == "unknown":
        blockers.append("unrecognized outer capsule contract")
    if envelope in ("legacy-cert-fw-tar", "modern-sign-public-fw-tar"):
        if payload_signature_state != "verified":
            blockers.append(f"nested payload signature is {payload_signature_state}")
        if bootstrap_signature_state != "verified":
            blockers.append(f"outer bootstrap signature is {bootstrap_signature_state}")
        if signer_chain_state != "verified":
            blockers.append("signer chain is not verified to an explicitly supplied trust root")
    if checksum_state == "invalid":
        blockers.append("nested fw.md5 is invalid")
    if profile is None:
        blockers.append("nested writer bytes are not in the evidence-backed allow-list")
    if not rootfs_member:
        blockers.append("capsule does not carry uramdisk.image.gz")

    evidence: list[str] = [
        f"outer envelope: {envelope}",
        "archive inspection was in-memory/read-only; no member was executed or extracted",
        "vendor shell performs no XOR/decryption/repacking step in the signed NAND capsule path",
    ]
    if profile is not None:
        evidence.extend(profile.notes)
    if rootfs_member:
        evidence.append(
            f"{rootfs_member} is supplied verbatim as {rootfs_container} to the known writer"
        )

    contract_proven = (
        envelope in ("legacy-cert-fw-tar", "modern-sign-public-fw-tar")
        and signer_chain_state == "verified"
        and payload_signature_state == "verified"
        and bootstrap_signature_state == "verified"
        and checksum_state != "invalid"
        and profile is not None
        and bool(rootfs_member)
    )

    return Am2VendorCapsuleAnalysis(
        capsule_path=str(path),
        capsule_sha256=_sha256(capsule_bytes),
        capsule_bytes=size,
        envelope=envelope,
        outer_members=outer_names,
        nested_members=nested_names,
        signer_member=signer_member,
        signer_pem_sha256=_sha256(signer_pem) if signer_pem else "",
        signer_spki_sha256=signer_spki,
        trusted_root_pem_sha256=root_pem_sha,
        trusted_root_spki_sha256=root_spki,
        signer_chain_state=signer_chain_state,
        payload_signature_state=payload_signature_state,
        bootstrap_signature_state=bootstrap_signature_state,
        nested_checksum_state=checksum_state,
        writer_member=writer_member,
        writer_sha256=writer_sha,
        writer_profile=profile.profile_id if profile else "unknown",
        rootfs_member=rootfs_member,
        rootfs_container=rootfs_container,
        storage_writes=_effective_writes(profile, nested_files) if profile else (),
        migrations=profile.migrations if profile else (),
        required_helpers=profile.required_helpers if profile else (),
        transform_semantics=(
            "verbatim-nested-member-write; no XOR/container transform in OTA writer"
            if profile
            else "unproven"
        ),
        evidence=tuple(evidence),
        blockers=tuple(blockers),
        vendor_capsule_contract_proven=contract_proven,
    )
