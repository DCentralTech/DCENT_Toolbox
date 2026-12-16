# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Typed contract + offline verifier + staged plan for the AM2/Xilinx
vendor-source FIRST INSTALL (Wave 3 of the stock→DCENT_OS OTA roadmap).

This module preserves the authenticated capsule contract and source-layout
history for ``am2-s19pro`` / ``am2-s19jpro-zynq``. The companion
``am2_first_install_executor`` implements the dual-UBI write, migration and
rollback path. ``am2_stock8_executor`` implements the exact eight-partition
stock transition through authenticated RAM recovery. Other single-slot
layouts still require their own executor.

* :func:`first_install_capsule_contract` — the exact manifest/member/
  signature contract a DCENT first-install capsule must satisfy. The
  firmware project builds against it; nothing here invents content.
* :func:`inspect_am2_first_install_capsule` — offline verdict for a
  candidate capsule (Ed25519 ``MANIFEST.sig`` against the pinned
  D-Central release key — the same authority as sysupgrade packages).
* :func:`plan_am2_first_install` — the staged ladder (capsule → recovery
  media → full-NAND backup → dry-run → witnessed capstone) with the
  per-source preflight and every blocker named.

Precedent, not authorization: the historical lab units home-unit first
installs prove a transition package CAN be accepted by the vendor-source
upgrade path on this platform; they do not authorize any current bytes.

This module never imports a transport, contacts a miner, starts a
subprocess, writes a block device, or authorizes a persistent write.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional, Union

from dcent_toolbox.core.am2_persistent_transaction import (
    LAYOUT_BRAIINS_DUAL_UBI,
    LAYOUT_DCENT_DUAL_UBI,
    LAYOUT_VNISH_LEGACY_RAMFS,
    LAYOUT_VNISH_XIL_ROOTFS,
)
from dcent_toolbox.core.install_package import verify_detached_release_signature

__all__ = [
    "Am2FirstInstallCapsuleReport",
    "Am2FirstInstallPlan",
    "Am2FirstInstallStage",
    "CAPSULE_PACKAGE_TYPE",
    "CAPSULE_SCHEMA",
    "FIRST_INSTALL_TARGETS",
    "SOURCE_LAYOUTS",
    "SOURCE_STOCK_3PART",
    "SOURCE_STOCK_8PART",
    "SOURCE_LUXOS_DUAL_UBI",
    "MECHANISM_BOOT_CHAIN_REPARTITION",
    "MECHANISM_INACTIVE_SLOT_WRITE",
    "canonical_first_install_source",
    "canonical_first_install_target",
    "first_install_capsule_contract",
    "first_install_source_facts",
    "inspect_am2_first_install_capsule",
    "plan_am2_first_install",
]

CAPSULE_SCHEMA = "dcentos.am2_xil_first_install.v1"
CAPSULE_PACKAGE_TYPE = "am2_first_install_transition"

MECHANISM_BOOT_CHAIN_REPARTITION = "boot_chain_repartition"
MECHANISM_INACTIVE_SLOT_WRITE = "inactive_slot_write"
MECHANISMS = frozenset({MECHANISM_BOOT_CHAIN_REPARTITION, MECHANISM_INACTIVE_SLOT_WRITE})

# Bitmain stock AM2 XIL: single firmware slot. The held S19j Pro stock
# decode (2026-08-15, sd2nand-zynq7007 20210515 + 2022/23 current-gen
# BMUs) pins SEVEN partitions mtd0-mtd6 (boot chain w/ BOOT×3 + marker in
# mtd0, VOLATILE ramdisk root mtd1, config mtd2, sig mtd3, log mtd4,
# update ramdisk mtd5, staging mtd6) — the older "3-partition" prose was
# S9-era lineage with no held capture behind it. Either way it cannot
# host DCENT_OS in place: one slot and a volatile root. The source key
# keeps its historical name for capsule-contract stability.
SOURCE_STOCK_3PART = "stock-3part-single-slot"
# Independently pinned by the held 26.08.1 AM2 SSH installer; never reinterpret
# the historical seven-partition key as this newer layout.
SOURCE_STOCK_8PART = "stock-8part-single-slot"
# LuxOS on AM2 XIL: BraiinsOS-derived dual-UBI is the *expected* dialect but
# no held /proc/mtd evidence exists — registered with dialect_proven=False so
# the planner fails closed on it until exact field evidence lands.
SOURCE_LUXOS_DUAL_UBI = "luxos-dual-ubi-mtd7-mtd8"

MANIFEST_MEMBER = "manifest.json"
SIGNATURE_MEMBER = "MANIFEST.sig"
STAGE1_MEMBER = "transition/stage1.sh"

MAX_CAPSULE_BYTES = 256 * 1024 * 1024
MAX_MEMBER_COUNT = 512
MAX_MEMBER_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True)
class _SourceSpec:
    label: str
    mechanism: str
    can_host_dc_in_place: bool
    dialect_proven: bool
    dialect_note: str


_SOURCES: dict[str, _SourceSpec] = {
    SOURCE_STOCK_8PART: _SourceSpec(
        label="Bitmain stock AM2 XIL (exact 8-partition 256 MiB NAND)",
        mechanism=MECHANISM_BOOT_CHAIN_REPARTITION,
        can_host_dc_in_place=False,
        dialect_proven=True,
        dialect_note=(
            "held 26.08.1 AM2 installer pins all eight partitions and the "
            "8 MiB transition-kernel window at mtd0+32 MiB; the original "
            "stock boot loader, ramfs and configs remain outside that window"
        ),
    ),
    SOURCE_STOCK_3PART: _SourceSpec(
        label=(
            "Bitmain stock AM2 XIL (single slot; decoded 7-partition "
            "mtd0-mtd6, volatile ramdisk root)"
        ),
        mechanism=MECHANISM_BOOT_CHAIN_REPARTITION,
        can_host_dc_in_place=False,
        dialect_proven=True,
        dialect_note=(
            "stock single-slot NAND cannot host DCENT_OS in place (one "
            "slot + / is a ramdisk on mtd1 — the held S19j Pro decode "
            "pins mtd0-mtd6 with every write offset); the transition "
            "stage must replace the boot chain and repartition on the "
            "intermediate boot (the S9-proven phase1→phase2 shape, at "
            "AM2 geometry and fw_setenv-only). Layout gate: `dcent "
            "stock-nand-writer match --family xil --proc-mtd <capture>`"
        ),
    ),
    LAYOUT_BRAIINS_DUAL_UBI: _SourceSpec(
        label="BraiinsOS (dual UBI firmware slots MTD7/MTD8)",
        mechanism=MECHANISM_INACTIVE_SLOT_WRITE,
        can_host_dc_in_place=True,
        dialect_proven=True,
        dialect_note=(
            "field-probed S19j Pro Braiins layout: two UBI firmware slots on "
            "MTD7/MTD8, redundant U-Boot env on MTD4"
        ),
    ),
    SOURCE_LUXOS_DUAL_UBI: _SourceSpec(
        label="LuxOS (expected BraiinsOS-derived dual UBI — unproven)",
        mechanism=MECHANISM_INACTIVE_SLOT_WRITE,
        can_host_dc_in_place=True,
        dialect_proven=False,
        dialect_note=(
            "no held LuxOS XIL /proc/mtd evidence; the dual-UBI dialect is "
            "inferred from the BraiinsOS derivation. Exact field layout "
            "evidence is required before any mechanism commitment"
        ),
    ),
    LAYOUT_VNISH_LEGACY_RAMFS: _SourceSpec(
        label="VNish legacy (ramfs on MTD1, env MTD4)",
        mechanism=MECHANISM_BOOT_CHAIN_REPARTITION,
        can_host_dc_in_place=False,
        dialect_proven=True,
        dialect_note=(
            "held S17/T17 vendor capsules write a ramfs to MTD1 (and "
            "conditionally MTD4): single-slot, cannot host DCENT in place"
        ),
    ),
    LAYOUT_VNISH_XIL_ROOTFS: _SourceSpec(
        label="VNish XIL (rootfs on MTD1)",
        mechanism=MECHANISM_BOOT_CHAIN_REPARTITION,
        can_host_dc_in_place=False,
        dialect_proven=True,
        dialect_note=(
            "held S19 XIL vendor capsule writes a rootfs to MTD1: "
            "single-slot, cannot host DCENT in place"
        ),
    ),
}

SOURCE_LAYOUTS = frozenset(_SOURCES)

_SINGLE_SLOT_SOURCES = frozenset(
    {SOURCE_STOCK_3PART, SOURCE_STOCK_8PART,
     LAYOUT_VNISH_LEGACY_RAMFS, LAYOUT_VNISH_XIL_ROOTFS}
)
_DUAL_UBI_SOURCES = frozenset({LAYOUT_BRAIINS_DUAL_UBI, SOURCE_LUXOS_DUAL_UBI})


@dataclass(frozen=True)
class _TargetSpec:
    board_target: str
    model: str
    recovery_command: str
    capsule_name_pattern: str
    target_blockers: tuple[str, ...]


FIRST_INSTALL_TARGETS: dict[str, _TargetSpec] = {
    "am2-s17p": _TargetSpec(
        board_target="am2-s17p", model="Antminer S17 / S17 Pro (AM2 XIL)",
        recovery_command="dcent recovery xilinx am2-xil-s17 --json",
        capsule_name_pattern="DCENT_FIRSTINSTALL_XIL2_S17_<version>.tar.gz",
        target_blockers=("Exact source NAND layout, native model payload and physical recovery remain per-unit requirements.",),
    ),
    "am2-s17plus": _TargetSpec(
        board_target="am2-s17plus", model="Antminer S17+ (AM2 XIL)",
        recovery_command="dcent recovery xilinx-held am2-s17plus --json",
        capsule_name_pattern="DCENT_FIRSTINSTALL_XIL2_S17Plus_<version>.tar.gz",
        target_blockers=("Held recovery inventory inspection does not produce a card; supply a separately verified usable recovery image.",),
    ),
    "am2-t17": _TargetSpec(
        board_target="am2-t17", model="Antminer T17 (AM2 XIL)",
        recovery_command="dcent recovery xilinx am2-xil-t17 --json",
        capsule_name_pattern="DCENT_FIRSTINSTALL_XIL2_T17_<version>.tar.gz",
        target_blockers=("Exact source NAND layout, native model payload and physical recovery remain per-unit requirements.",),
    ),
    "am2-t17plus": _TargetSpec(
        board_target="am2-t17plus", model="Antminer T17+ (AM2 XIL)",
        recovery_command="dcent recovery xilinx-held am2-t17plus --json",
        capsule_name_pattern="DCENT_FIRSTINSTALL_XIL2_T17Plus_<version>.tar.gz",
        target_blockers=("Held recovery inventory inspection does not produce a card; supply a separately verified usable recovery image.",),
    ),
    "am2-s19pro": _TargetSpec(
        board_target="am2-s19pro",
        model="Antminer S19 Pro (AM2 XIL)",
        recovery_command="dcent recovery xilinx am2-xil-s19pro --json",
        capsule_name_pattern="DCENT_FIRSTINSTALL_XIL3_S19Pro_<version>.tar.gz",
        target_blockers=(
            "S19 Pro persistent NAND flash never performed; the writer "
            "inherits the S19j Pro 23/179/210 UBI template and exact S19 Pro "
            "partition/LEB geometry remains unverified.",
            "Historical lab unit proof covered an earlier writer and does not "
            "authorize the current bytes.",
        ),
    ),
    "am2-s19jpro-zynq": _TargetSpec(
        board_target="am2-s19jpro-zynq",
        model="Antminer S19j Pro (AM2 XIL)",
        recovery_command="dcent recovery xilinx am2-xil-s19jpro --json",
        capsule_name_pattern="DCENT_FIRSTINSTALL_XIL3_S19jPro_<version>.tar.gz",
        target_blockers=(
            "Dual-UBI first install has an executor with exact source/slot "
            "preflight and vendor-state archival; single-slot boot-chain "
            "migration still requires its separate transition implementation.",
            "Home-unit lab unit (EEPROM 0x51 / dsPIC 0x22) is NOT public "
            "install GO evidence.",
        ),
    ),
}

_TARGET_ALIASES = {
    "am2-s17": "am2-s17p", "am2-s17p": "am2-s17p",
    "am2-s17pro": "am2-s17p", "am2-s17pro-zynq": "am2-s17p",
    "am2-s17plus": "am2-s17plus", "am2-t17": "am2-t17", "am2-t17plus": "am2-t17plus",
    "am2-s19pro": "am2-s19pro",
    "am2-s19pro-zynq": "am2-s19pro",
    "am2-s19jpro": "am2-s19jpro-zynq",
    "am2-s19jpro-zynq": "am2-s19jpro-zynq",
}


def _canonical_target(target: str) -> str:
    key = target.strip().lower()
    if key not in _TARGET_ALIASES:
        raise ValueError(
            f"unknown AM2 first-install board target: {target!r} "
            f"(known: {', '.join(sorted(FIRST_INSTALL_TARGETS))})"
        )
    return _TARGET_ALIASES[key]


def canonical_first_install_target(target: str) -> str:
    """Public exact AM2 target canonicalizer; source geometry is separate."""

    return _canonical_target(target)


def _canonical_source(source: str) -> str:
    key = source.strip().lower()
    if key == LAYOUT_DCENT_DUAL_UBI:
        raise ValueError(
            "source is already DCENT_OS (dcent-dual-ubi-mtd7-mtd8): first "
            "install does not apply — use the DCENT_OS→DCENT_OS persistent "
            "self-update lab route instead"
        )
    if key not in _SOURCES:
        raise ValueError(
            f"unknown AM2 first-install source layout: {source!r} "
            f"(known: {', '.join(sorted(_SOURCES))})"
        )
    return key


def canonical_first_install_source(source: str) -> str:
    """Public source-layout canonicalizer (fail-closed, DCENT source refused)."""

    return _canonical_source(source)


def first_install_source_facts(source: str) -> dict:
    """Public per-source dialect facts (mechanism, hosting, proof state)."""

    key = _canonical_source(source)
    spec = _SOURCES[key]
    return {
        "source_layout": key,
        "label": spec.label,
        "transition_mechanism": spec.mechanism,
        "can_host_dc_in_place": spec.can_host_dc_in_place,
        "dialect_proven": spec.dialect_proven,
        "dialect_note": spec.dialect_note,
    }


# --- the typed capsule contract -------------------------------------------------


def first_install_capsule_contract() -> dict:
    """The exact contract a DCENT AM2/XIL first-install capsule must satisfy.

    This is the type of the typed evidence gap: the firmware project builds
    against it, :func:`inspect_am2_first_install_capsule` enforces it, and
    no persistent-write lane may open before a capsule passes it.
    """

    return {
        "kind": "am2_xil_first_install_capsule_contract",
        "schema": CAPSULE_SCHEMA,
        "package_type": CAPSULE_PACKAGE_TYPE,
        "container": (
            "gzipped tar; regular-file members only; relative paths; no "
            "symlinks/hardlinks/devices; every member except manifest.json "
            "and MANIFEST.sig must be declared in manifest checksums"
        ),
        "signature": (
            "detached MANIFEST.sig (64-byte Ed25519 or 128-char hex) over "
            "the exact manifest.json bytes, verified against the pinned "
            "D-Central release key (the sysupgrade authority; an embedded "
            "release_pubkey, when present, must match the pin — "
            "self-certifying capsules are rejected)"
        ),
        "manifest_fields": {
            "schema": CAPSULE_SCHEMA,
            "package_type": CAPSULE_PACKAGE_TYPE,
            "version": "non-empty version string",
            "board_target": (
                "one first-install target or alias: "
                + ", ".join(sorted({*FIRST_INSTALL_TARGETS, *_TARGET_ALIASES}))
            ),
            "accepted_source_layouts": (
                "non-empty list; one storage dialect per capsule (mixing "
                "single-slot and dual-UBI sources is refused — split per "
                "source generation); "
                + ", ".join(sorted(_SOURCES))
            ),
            "transition_mechanism": (
                f"one of {MECHANISM_BOOT_CHAIN_REPARTITION} (single-slot "
                "sources: boot-chain replacement + intermediate repartition "
                "boot) or {MECHANISM_INACTIVE_SLOT_WRITE} (dual-UBI "
                "sources: write the inactive slot, fw_setenv flip)"
            ),
            "post_install_artifact": (
                "the DCENT sysupgrade artifact the capsule converges to "
                "(e.g. DCENTOS_XIL3_S19jPro_<version>.tar)"
            ),
            "migration_scope": (
                "declared persistent-state migration (e.g. /overlay→/data "
                "namespace inventory + serial/config migration); "
                "'none' must be explicit, never omitted"
            ),
            "checksums": "member name → sha256 hex, covering every payload member",
        },
        "required_members": {
            MECHANISM_BOOT_CHAIN_REPARTITION: (
                f"manifest.json, MANIFEST.sig, {STAGE1_MEMBER} "
                "(the nohup-safe on-target transition script), plus every "
                "boot-chain member the manifest declares"
            ),
            MECHANISM_INACTIVE_SLOT_WRITE: (
                "manifest.json, MANIFEST.sig; payload may be embedded "
                "(declared members) or bound via post_install_artifact"
            ),
        },
        "naming_convention": "DCENT_FIRSTINSTALL_XIL3_<Model>_<version>.tar.gz",
        "anti_forgery": (
            "unsigned, placeholder-key, self-certified, or "
            "contract-mismatched capsules never yield capsule_ready"
        ),
        "precedent_not_authority": (
            "the historical lab units home-unit first installs prove the "
            "vendor-source upgrade path CAN accept a transition package; "
            "they authorize no current bytes"
        ),
    }


# --- offline capsule verifier ----------------------------------------------------


@dataclass(frozen=True)
class Am2FirstInstallCapsuleReport:
    verdict: str
    capsule_path: str
    failures: tuple[str, ...] = ()
    capsule_sha256: str = ""
    capsule_bytes: int = 0
    board_target: str = ""
    version: str = ""
    transition_mechanism: str = ""
    accepted_source_layouts: tuple[str, ...] = ()
    post_install_artifact: str = ""
    migration_scope: str = ""
    members: tuple[str, ...] = ()
    signature_state: str = ""
    device_contact: str = "none"
    network_contact: str = "none"
    persistent_write_authorized: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _read_capsule_members(path: Path) -> tuple[dict[str, bytes], str, int]:
    """Safely read a capsule into memory; returns (files, sha256, size)."""

    size = path.stat().st_size
    if size <= 0 or size > MAX_CAPSULE_BYTES:
        return {}, "", size
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        raw = b""
        while True:
            chunk = handle.read(64 * 1024)
            if not chunk:
                break
            if len(raw) + len(chunk) > MAX_CAPSULE_BYTES:
                return {}, "", size
            raw += chunk
            digest.update(chunk)
    files: dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            members = tar.getmembers()
            if len(members) > MAX_MEMBER_COUNT:
                return {}, digest.hexdigest(), size
            for member in members:
                name = member.name
                if (
                    not name
                    or name.startswith("/")
                    or name.startswith("\\")
                    or ":" in name.split("/")[0]
                    or ".." in name.split("/")
                    or name != name.strip()
                ):
                    return {}, digest.hexdigest(), size
                if member.isdir():
                    continue
                if not member.isfile():
                    return {}, digest.hexdigest(), size
                if member.size > MAX_MEMBER_BYTES:
                    return {}, digest.hexdigest(), size
                handle_f = tar.extractfile(member)
                if handle_f is None:
                    return {}, digest.hexdigest(), size
                files[name] = handle_f.read(MAX_MEMBER_BYTES + 1)
                if len(files[name]) > MAX_MEMBER_BYTES:
                    return {}, digest.hexdigest(), size
    except (tarfile.TarError, OSError, EOFError):
        return {}, digest.hexdigest(), size
    return files, digest.hexdigest(), size


def _decode_signature(data: bytes) -> Optional[bytes]:
    if len(data) == 64:
        return data
    try:
        text = data.decode("ascii").strip()
        raw = bytes.fromhex(text)
    except (UnicodeDecodeError, ValueError):
        return None
    return raw if len(raw) == 64 else None


def inspect_am2_first_install_capsule(
    capsule_path: Union[str, os.PathLike],
) -> Am2FirstInstallCapsuleReport:
    """Offline verdict for a candidate AM2/XIL first-install capsule.

    Verdicts: ``capsule_ready`` / ``capsule_missing`` / ``capsule_unreadable``
    / ``capsule_manifest_invalid`` / ``capsule_signature_untrusted`` /
    ``capsule_contract_mismatch`` / ``capsule_checksum_mismatch``.
    """

    path = Path(capsule_path)
    if path.is_symlink() or not path.is_file():
        return Am2FirstInstallCapsuleReport(
            verdict="capsule_missing",
            capsule_path=str(path),
            failures=("capsule file is missing (or not a regular file)",),
        )

    files, sha256, size = _read_capsule_members(path)
    if not files:
        return Am2FirstInstallCapsuleReport(
            verdict="capsule_unreadable",
            capsule_path=str(path),
            failures=(
                "capsule is not a safely readable gzipped tar of bounded "
                "regular files (unsafe member, archive error, or size out "
                "of bounds)",
            ),
            capsule_sha256=sha256,
            capsule_bytes=size,
        )

    manifest_bytes = files.get(MANIFEST_MEMBER)
    if manifest_bytes is None:
        return Am2FirstInstallCapsuleReport(
            verdict="capsule_manifest_invalid",
            capsule_path=str(path),
            failures=(f"{MANIFEST_MEMBER} member is missing",),
            capsule_sha256=sha256,
            capsule_bytes=size,
            members=tuple(sorted(files)),
        )
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return Am2FirstInstallCapsuleReport(
            verdict="capsule_manifest_invalid",
            capsule_path=str(path),
            failures=(f"{MANIFEST_MEMBER} is not valid UTF-8 JSON: {exc}",),
            capsule_sha256=sha256,
            capsule_bytes=size,
            members=tuple(sorted(files)),
        )
    if not isinstance(manifest, dict):
        return Am2FirstInstallCapsuleReport(
            verdict="capsule_manifest_invalid",
            capsule_path=str(path),
            failures=(f"{MANIFEST_MEMBER} is not a JSON object",),
            capsule_sha256=sha256,
            capsule_bytes=size,
            members=tuple(sorted(files)),
        )

    def _field(name: str) -> object:
        return manifest.get(name, manifest.get(_camel(name)))

    def _camel(name: str) -> str:
        head, *rest = name.split("_")
        return head + "".join(part.title() for part in rest)

    failures: list[str] = []
    signature_problem = False

    # Signature FIRST: an untrusted manifest's claims must not be evaluated.
    signature = files.get(SIGNATURE_MEMBER)
    signature_state = ""
    if signature is None:
        signature_state = f"{SIGNATURE_MEMBER} member is missing"
        failures.append(signature_state)
        signature_problem = True
    else:
        decoded = _decode_signature(signature)
        if decoded is None:
            signature_state = f"{SIGNATURE_MEMBER} is not a 64-byte Ed25519 signature"
            failures.append(signature_state)
            signature_problem = True
        else:
            embedded = _field("release_pubkey")
            embedded_bytes = None
            if isinstance(embedded, str) and embedded.strip():
                try:
                    embedded_bytes = bytes.fromhex(embedded.strip())
                except ValueError:
                    failures.append(
                        "manifest release_pubkey is not valid hex (32-byte Ed25519 key expected)"
                    )
            problem = verify_detached_release_signature(
                manifest_bytes=manifest_bytes,
                signature=decoded,
                embedded_pubkey=embedded_bytes,
            )
            signature_state = problem or "verified against the pinned D-Central release key"
            if problem:
                failures.append(problem)
                signature_problem = True

    board_target = str(_field("board_target") or "")
    version = str(_field("version") or "")
    mechanism = str(_field("transition_mechanism") or "")
    post_install = str(_field("post_install_artifact") or "")
    migration_scope = str(_field("migration_scope") or "")
    raw_sources = _field("accepted_source_layouts")
    accepted: tuple[str, ...] = ()
    if isinstance(raw_sources, list) and all(isinstance(item, str) for item in raw_sources):
        accepted = tuple(dict.fromkeys(raw_sources))

    if _field("schema") != CAPSULE_SCHEMA:
        failures.append(f"manifest schema != {CAPSULE_SCHEMA}")
    if _field("package_type") != CAPSULE_PACKAGE_TYPE:
        failures.append(f"manifest package_type != {CAPSULE_PACKAGE_TYPE}")
    if not version:
        failures.append("manifest version is missing/empty")
    if not post_install:
        failures.append("manifest post_install_artifact is missing/empty")
    if not migration_scope:
        failures.append(
            "manifest migration_scope is missing (an explicit 'none' is "
            "required, never omission)"
        )
    canonical_board = ""
    try:
        canonical_board = _canonical_target(board_target)
    except ValueError:
        failures.append(
            "manifest board_target is not an AM2 first-install target "
            f"or alias: {board_target!r}"
        )
    if mechanism not in MECHANISMS:
        failures.append(f"transition_mechanism is not one of {sorted(MECHANISMS)}")
    if not accepted:
        failures.append(
            "accepted_source_layouts is missing, empty, or not a list of strings"
        )
    else:
        for layout in accepted:
            if layout == LAYOUT_DCENT_DUAL_UBI:
                failures.append(
                    "accepted_source_layouts includes dcent-dual-ubi-mtd7-mtd8 "
                    "(already DCENT_OS — the persistent self-update route is "
                    "the lane, not first install)"
                )
            elif layout not in _SOURCES:
                failures.append(f"accepted_source_layouts entry is unknown: {layout!r}")
        single = [s for s in accepted if s in _SINGLE_SLOT_SOURCES]
        dual = [s for s in accepted if s in _DUAL_UBI_SOURCES]
        if single and dual:
            failures.append(
                "accepted_source_layouts mixes single-slot and dual-UBI "
                "dialects — one storage dialect per capsule (split per "
                "source generation)"
            )
        elif single and mechanism != MECHANISM_BOOT_CHAIN_REPARTITION:
            failures.append(
                "single-slot source layouts require transition_mechanism "
                f"{MECHANISM_BOOT_CHAIN_REPARTITION}"
            )
        elif dual and mechanism != MECHANISM_INACTIVE_SLOT_WRITE:
            failures.append(
                "dual-UBI source layouts require transition_mechanism "
                f"{MECHANISM_INACTIVE_SLOT_WRITE}"
            )

    declared = _field("checksums")
    checksums: dict[str, str] = (
        declared if isinstance(declared, dict) else {}
    )
    payload_members = sorted(set(files) - {MANIFEST_MEMBER, SIGNATURE_MEMBER})
    if not isinstance(declared, dict):
        failures.append("manifest checksums is missing or not an object")
    else:
        # an empty checksums object is legitimate only for a capsule whose
        # entire contract is the signed manifest (dual-UBI binding lane);
        # any payload member must be declared or it is undeclared content
        undeclared = [m for m in payload_members if m not in checksums]
        if undeclared:
            failures.append(
                "undeclared archive members (not in manifest checksums): "
                + ", ".join(sorted(undeclared))
            )
        phantom = [m for m in checksums if m not in files]
        if phantom:
            failures.append(
                "checksums declare members absent from the archive: "
                + ", ".join(sorted(phantom))
            )
    if (
        mechanism == MECHANISM_BOOT_CHAIN_REPARTITION
        and STAGE1_MEMBER not in files
    ):
        failures.append(
            f"{STAGE1_MEMBER} is required for transition_mechanism "
            f"{MECHANISM_BOOT_CHAIN_REPARTITION}"
        )

    checksum_failures = False
    for name in payload_members:
        expected = checksums.get(name)
        if expected is None:
            continue
        actual = hashlib.sha256(files[name]).hexdigest()
        if not isinstance(expected, str) or expected.lower() != actual:
            checksum_failures = True
            failures.append(f"member checksum mismatch: {name}")

    verdict = "capsule_ready"
    if signature_problem:
        verdict = "capsule_signature_untrusted"
    elif checksum_failures:
        verdict = "capsule_checksum_mismatch"
    elif failures:
        verdict = "capsule_contract_mismatch"

    return Am2FirstInstallCapsuleReport(
        verdict=verdict,
        capsule_path=str(path),
        failures=tuple(failures),
        capsule_sha256=sha256,
        capsule_bytes=size,
        board_target=canonical_board,
        version=version,
        transition_mechanism=mechanism,
        accepted_source_layouts=accepted,
        post_install_artifact=post_install,
        migration_scope=migration_scope,
        members=tuple(sorted(files)),
        signature_state=signature_state,
    )


# The capsule is the PRIMARY lane, not the only one (operator challenge
# 2026-08-14: "find all the ways"). Each alternative is a real, named path
# with its own missing piece — none authorizes anything by being listed.
_ALTERNATIVE_LANES = (
    {
        "lane": "s9-shaped-toolbox-driven-two-reboot",
        "shape": (
            "extend the S9-proven stock_phase1/phase2 method to am2 "
            "geometry: no capsule — the toolbox generates stage1 and "
            "bundles the vendor boot chain the way the S9 lane bundles "
            "BraiinsOS; single-slot stock gets the boot-chain + "
            "repartition first boot, then the DCENT UBI write"
        ),
        "missing": (
            "am2 geometry extension of STOCK_PHASE1/STOCK_PHASE2 in "
            "stage1_builder + the nandsim harness am2 arm; stock root SSH "
            "via the per-stock-label BMU rail (re_pending)"
        ),
    },
    {
        "lane": "braiinsos-intermediate-then-inactive-slot",
        "shape": (
            "stock -> BraiinsOS via the vendor-supported upgrade path (the "
            "lab units provenance), then the braiinsos-source first install "
            "= inactive-slot write on the proven dual-UBI dialect "
            "(mtd7/mtd8) — the same mechanism class as the DCENT_OS "
            "self-update, driven by a shell writer over vendor SSH"
        ),
        "missing": (
            "source ARM dependency closure for the callable dual-UBI "
            "executor; inactive-volume provisioning for other layouts; "
            "physical boot, mining and rollback validation"
        ),
    },
    {
        "lane": "per-stock-label-bmu-first-install",
        "shape": (
            "after the re_pending stock-unlock foothold lands (per-label "
            "BMU rail), root SSH + the capsule or the S9-shaped writer "
            "both become drivable — one payload family unlocks XIL, AML, "
            "and CV stock alike (Bitmain's update surface is board-uniform)"
        ),
        "missing": (
            "the per-label foothold payloads themselves (silk-rope class, "
            "clean-room from the held stock corpus)"
        ),
    },
)


# --- staged first-install plan ---------------------------------------------------


@dataclass(frozen=True)
class Am2FirstInstallStage:
    order: int
    name: str
    state: str
    plan_command: str
    gate: str

    def to_dict(self) -> dict:
        return asdict(self)


# Per-UNIT degraded-hardware admission (lane C1 adjudication, 2026-10-11).
# These items are appended to EVERY source's preflight because they gate the
# unit, not the storage dialect: the corruption-prevention invariants
# (2026-04-29) refuse a persistent install on a target whose hashboard EEPROM
# returns an unreadable/untrusted header or whose dsPIC reports degraded
# firmware. The 2026-06-18 lab unit blocks (EEPROM 0x51 unreadable, dsPIC 0x22
# silent/0xff) are conditions of THAT unit's degraded hashboard silicon, not
# properties of the am2-s19j model: the same unit's 0x50/0x52 decode cleanly
# as BHB42601 and healthy am2 units (.77 G2, 2026-09-02; lab units dsPICs
# 0x20..0x22 responsive) pass the same probes. A healthy unit therefore
# clears these gates without any override; --accept-degraded-hardware /
# DCENT_AM2_TRUST_DEGRADED_FW=1 remain lab-only and are NOT part of this
# route. Canonical dossier:
# internal development notes
_UNIT_HARDWARE_HEALTH_PREFLIGHT = (
    "hashboard EEPROM health at 0x50-0x52: the bounded at24 preamble check requires "
    "a qualified S19j Pro and a bound reader at each slot. An unavailable reader "
    "leaves that slot unconfirmed. An observed bad header is a finding on that unit, "
    "never a model property.",
    "dsPIC voltage-controller health: measured fw=0x86 or a slot NACK raises a "
    "severe install warning requiring --accept-degraded-hardware. Runtime voltage "
    "protections apply independently. Daemon lab overrides are not part of this route.",
)

_SOURCE_PREFLIGHT = {
    SOURCE_STOCK_8PART: (
        "exact held eight-partition 256 MiB /proc/mtd and actual MTD device identities",
        "authenticated root shell, exact-unit full stock NAND backup and recovery image",
        "verified tools initialize future environment through fw_setenv only",
        "transition payloads and original kernel recovery read back before kernel commit",
    ),
    SOURCE_STOCK_3PART: (
        "exact /proc/mtd capture must match the decoded 7-partition "
        "single-slot stock dialect (mtd0-mtd6; `dcent stock-nand-writer "
        "match --family xil`) and pin the unpinned labels/sizes into the "
        "corpus — fail closed on unknown",
        "root shell on the exact unit (stock SSH or the stock-unlock lane "
        "for the probed label; SD/UART otherwise)",
        "on-target transition dry-run on read-only mounts before any write",
        "mining quiesced + fans at safe PWM before the boot-chain write",
    ),
    LAYOUT_BRAIINS_DUAL_UBI: (
        "exact /proc/mtd dual-UBI map (two firmware slots MTD7/MTD8, env MTD4)",
        "active slot derived ONLY from ubi.mtd=7 or ubi.mtd=8; the other slot is the write target",
        "inactive-slot geometry fits the 23/179 LEB template before provisioning",
        "/overlay namespace inventory staged for /data migration before the selector flip",
    ),
    SOURCE_LUXOS_DUAL_UBI: (
        "CAPTURE exact LuxOS /proc/mtd first — the dual-UBI dialect is inferred, not proven",
        "root shell on the exact unit (LuxOS SSH policy)",
        "inactive-slot geometry + LEB template verified against the captured map",
        "/config namespace archived into /data before the selector flip",
    ),
    LAYOUT_VNISH_LEGACY_RAMFS: (
        "exact /proc/mtd ramfs dialect (MTD1 ramfs, MTD4 env) confirmed",
        "root shell on the exact unit",
        "serial-number/config state inventoried (the held vendor capsule migrates only the stock serial)",
        "on-target transition dry-run on read-only mounts before any write",
    ),
    LAYOUT_VNISH_XIL_ROOTFS: (
        "exact /proc/mtd single-rootfs dialect (rootfs MTD1) confirmed",
        "root shell on the exact unit",
        "serial/config state inventoried (vendor capsule migrates the stock serial only)",
        "on-target transition dry-run on read-only mounts before any write",
    ),
}


@dataclass(frozen=True)
class Am2FirstInstallPlan:
    kind: str = "am2_xil_first_install_plan"
    board_target: str = ""
    model: str = ""
    source_layout: str = ""
    source_label: str = ""
    transition_mechanism: str = ""
    can_host_dc_in_place: bool = False
    dialect_proven: bool = True
    dialect_note: str = ""
    env_flip_policy: str = (
        "fw_setenv only (libubootenv, redundant-copy-atomic); raw "
        "dd/flash_erase/nandwrite on MTD4 is forbidden — the AM2 pl35x "
        "weak-ECC env was bricked twice by the raw flip"
    )
    expected_capsule: str = ""
    capsule: Optional[dict] = None
    alternatives: tuple[dict[str, str], ...] = ()
    preflight: tuple[str, ...] = ()
    stages: tuple[Am2FirstInstallStage, ...] = field(default_factory=tuple)
    blockers: tuple[str, ...] = ()
    precedent_note: str = (
        "the historical lab units home-unit first installs prove the "
        "vendor-source upgrade path CAN accept a transition package on this "
        "platform; they authorize no current bytes"
    )
    live_executor: str = "not_built"
    plan_only: bool = True
    authorizes_execution: bool = False
    persistent_write_authorized: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "plan_only"
    proof_scope: str = "local-am2-xil-first-install-plan-only"

    def to_dict(self) -> dict:
        return asdict(self)


def plan_am2_first_install(
    board_target: str,
    source_layout: str,
    capsule_path: Optional[Union[str, os.PathLike]] = None,
) -> Am2FirstInstallPlan:
    """Offline staged plan for one AM2/XIL vendor-source first install.

    Fail-closed: unknown targets/layouts raise; an already-DCENT source is
    redirected to the persistent self-update route; without a verified
    capsule the plan enumerates exactly what is missing and authorizes
    nothing. With a ``capsule_ready`` report the contract stage flips to
    satisfied. Execution remains a separate confirmed command. Dual-UBI
    and exact stock8 capsules must also pass their executor's admission.
    """

    target = _canonical_target(board_target)
    source = _canonical_source(source_layout)
    spec = _SOURCES[source]
    tspec = FIRST_INSTALL_TARGETS[target]

    capsule_report = (
        inspect_am2_first_install_capsule(capsule_path) if capsule_path else None
    )
    capsule_state = capsule_report.verdict if capsule_report else "capsule_not_published"

    dual_ubi = spec.mechanism == MECHANISM_INACTIVE_SLOT_WRITE
    stock8 = source == SOURCE_STOCK_8PART
    executor_available = dual_ubi or stock8
    executor_state = ("dual_ubi_posix_ssh_v1" if dual_ubi else
                      "stock8_ram_recovery_posix_ssh_v1" if stock8 else "not_built")
    executor_input_error = ""
    if dual_ubi:
        from dcent_toolbox.core.am2_first_install_executor import executable_capsule_members
        if capsule_path:
            try:
                executable_capsule_members(Path(capsule_path), target, source)
            except ValueError as error:
                executor_input_error = str(error)
        else:
            executor_input_error = "signed embedded kernel/rootfs and canonical stage1 are required"
    elif stock8:
        from dcent_toolbox.core.am2_stock8_executor import executable_stock8_members
        if capsule_path:
            try:
                _, executable_digest = executable_stock8_members(Path(capsule_path), target)
                if executable_digest != capsule_report.capsule_sha256:
                    raise ValueError("capsule changed between contract and stock8 executable review")
            except (ValueError, OSError) as error:
                executor_input_error = str(error)
        else:
            executor_input_error = (
                "signed stock8 kernel/rootfs, canonical stage1 and authenticated "
                "RAM recovery transition inputs are required"
            )
    blockers: list[str] = [
        ("the dual-UBI executor requires an exact-unit full-NAND backup, "
         "pinned recovery media and an explicit config; this offline plan "
         "performs no device contact or write" if dual_ubi else
         "the stock8 executor requires an exact-unit eight-partition stock "
         "backup, original serial/MAC identity, pinned recovery media and "
         "explicit mining configuration; kernel commit, operator reboot and "
         "RAM recovery resume remain separately confirmed steps" if stock8 else
         "no stock single-slot first-install executor exists; this plan "
         "authorizes no device contact and no write"),
        "collect the witnessed capstone (first install, boot and manual "
        "rollback) after qualified beta installation before claiming "
        "hardware-validated release support",
    ]
    if executor_input_error:
        blockers.append("executable capsule inputs: " + executor_input_error)
    if capsule_state != "capsule_ready":
        blockers.append(
            f"first-install capsule state is {capsule_state}: publish a "
            f"capsule satisfying the typed contract "
            f"({tspec.capsule_name_pattern}) and pass "
            f"`dcent am2-first-install inspect` first"
        )
    else:
        capsule_board = capsule_report.board_target if capsule_report else ""
        capsule_sources = (
            capsule_report.accepted_source_layouts if capsule_report else ()
        )
        if capsule_board != target:
            blockers.append(
                f"capsule board_target {capsule_board!r} does not bind this "
                f"target {target!r}"
            )
        if source not in capsule_sources:
            blockers.append(
                "capsule does not accept this source layout "
                f"({source}); accepted: {', '.join(capsule_sources)}"
            )
    if not spec.dialect_proven:
        blockers.append(
            f"source dialect unproven: {spec.dialect_note}"
        )
    blockers.extend(tspec.target_blockers)

    contract_state = (
        "satisfied" if capsule_state == "capsule_ready" else f"blocked ({capsule_state})"
    )
    dry_run_state = (
        "ready_for_operator" if capsule_state == "capsule_ready" else "blocked_by_capsule"
    )
    if stock8 and executor_input_error and capsule_state == "capsule_ready":
        contract_state = "executor_inputs_incomplete"
        dry_run_state = "executor_inputs_incomplete"
    stages = (
        Am2FirstInstallStage(
            order=1,
            name="capsule contract",
            state=contract_state,
            plan_command=(
                f"dcent am2-first-install inspect --capsule <{tspec.capsule_name_pattern}>"
            ),
            gate=(
                "operator-Ed25519-signed, versioned, source-dialect-bound "
                "transition capsule passes the typed contract (the "
                "historical lab units precedent is not authority)"
            ),
        ),
        Am2FirstInstallStage(
            order=2,
            name="recovery media in hand",
            state="ready_for_operator",
            plan_command=tspec.recovery_command,
            gate=(
                "AM2 SD recovery image staged and physically in hand "
                "before any backup or write step"
            ),
        ),
        Am2FirstInstallStage(
            order=3,
            name="full-NAND backup + readback",
            state="ready_for_operator",
            plan_command=(
                "dcent am2-first-install backup-stock8 --help" if stock8 else
                "dcent backup prepare-am2-persistent-lab <ip> --artifact-dir <dir>"
            ),
            gate=(
                "capture all eight original stock NAND partitions and serial "
                "for the exact MAC; verify every saved partition before "
                "building the original-kernel recovery and migration inputs" if stock8 else
                "external-recovery-root backup of the exact unit with "
                "SHA-256 readback verification of every MTD partition "
                "before any write"
            ),
        ),
        Am2FirstInstallStage(
            order=4,
            name="dry-run",
            state=dry_run_state,
            plan_command=(
                f"dcent am2-first-install plan --board-target {target} "
                f"--source {source} --capsule <path>"
            ),
            gate=(
                "offline stock8 executable capsule inputs reviewed; this plan "
                "contacts no device. The executor verifies the exact live "
                "stock map, unit identity, backup and configuration before "
                "committing the transition kernel last" if stock8 else
                "offline capsule and recovery inputs reviewed; this plan "
                "contacts no device. The executor checks the live unit and "
                "inactive storage before its first write"
            ),
        ),
        Am2FirstInstallStage(
            order=5,
            name="witnessed capstone",
            state=("executor_inputs_incomplete" if executor_input_error else
                   "ready_for_qualified_tester") if executor_available else "operator_gated_executor_not_built",
            plan_command=("dcent am2-first-install execute --help" if executor_available else
                          "(stock boot-chain transition implementation required)"),
            gate=(
                "confirmed stock8 execution commits the transition kernel "
                "last and never reboots. After operator reboot into admitted "
                "RAM recovery, resume with --recovery-boot --action install "
                "--yes using the retained session and SSH custody. Preserve "
                "the original backup for restore-stock8; collect boot health, "
                "accepted shares and manual rollback evidence afterward" if stock8 else
                "confirmed experimental install with exact-unit backup and "
                "usable recovery media. Collect boot health, accepted shares "
                "and manual rollback evidence AFTER the first install; these "
                "are not prerequisites for its first experimental execution"
            ),
        ),
    )

    return Am2FirstInstallPlan(
        board_target=target,
        model=tspec.model,
        source_layout=source,
        source_label=spec.label,
        transition_mechanism=spec.mechanism,
        can_host_dc_in_place=spec.can_host_dc_in_place,
        dialect_proven=spec.dialect_proven,
        dialect_note=spec.dialect_note,
        expected_capsule=tspec.capsule_name_pattern,
        capsule=capsule_report.to_dict() if capsule_report else None,
        alternatives=_ALTERNATIVE_LANES,
        preflight=_SOURCE_PREFLIGHT[source] + _UNIT_HARDWARE_HEALTH_PREFLIGHT,
        stages=stages,
        blockers=tuple(blockers),
        live_executor=executor_state,
    )
