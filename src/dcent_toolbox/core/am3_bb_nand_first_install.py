# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Typed contract + offline verifier + staged plan for the AM335x
BeagleBone (BB) S19j Pro NAND OTA first-install lane (Wave 4 of the
stock→DCENT_OS OTA roadmap, promoted from "decision" to "typed gap" by the
2026-08-14 S19j-Pro-all-boards session).

Why this module exists: BB is the one S19j Pro control board where the
NETWORK ACCESS side is fully solved (stock ships SSH on as
``miner:miner``; root via the 22322 privesc lane) yet NO NAND OTA install
lane exists — SD-first is the only policy lane. Industry precedent proves
the lane shape is real, not speculative:

* a held competitor-corpus RE note (research/s19j/, the
  2026-05-17 BB SD-card RE) documents a production BB network installer
  that writes ONE raw kernel-with-embedded-initramfs image to the nvdata
  MTD (mtd11) after ``flash_erase``, leaving the Bitmain
  BootROM→SPL→U-Boot front end and the factory recovery rootfs (mtd8)
  100% intact.
* VNish ships S19j Pro BB *NAND* installers (uImage + uramdisk + dtb).
* LuxOS itself raw-writes the BB bootenv partition (mtd5) in its own
  uninstall path — observed on the live `lab unit` unit.

None of that authorizes DCENT bytes. DCENT_OS on BB has NEVER cold-booted
(the SD witness is still pending), the hardware-enablement matrix keeps
``persistent_update_allowed=false`` for ``am3-bb-s19jpro``, and no live
executor exists. This module makes the gap TYPED so the lane is buildable
the moment the gates land:

* :func:`bb_nand_first_install_contract` — the exact manifest/member/
  signature contract a DCENT BB NAND transition capsule must satisfy.
* :func:`inspect_am3_bb_nand_capsule` — offline verdict for a candidate
  capsule (Ed25519 ``MANIFEST.sig`` against the pinned D-Central release
  key, the same authority as sysupgrade/am2 capsules).
* :func:`plan_am3_bb_nand_first_install` — the staged ladder (SD cold-boot
  witness → capsule → live layout capture → full-NAND backup + restore
  proof → dry-run → witnessed capstone), every blocker named.

This module never imports a transport, contacts a miner, starts a
subprocess, writes a block device, or authorizes a persistent write.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional, Union

from dcent_toolbox.core.am2_xil_first_install import (
    _decode_signature,
    _read_capsule_members,
)
from dcent_toolbox.core.install_package import verify_detached_release_signature

__all__ = [
    "Am3BbNandCapsuleReport",
    "Am3BbNandFirstInstallPlan",
    "Am3BbNandFirstInstallStage",
    "BB_NAND_TARGET",
    "CAPSULE_PACKAGE_TYPE",
    "CAPSULE_SCHEMA",
    "MECHANISM_NVDATA_KERNEL_WINDOW",
    "MANIFEST_MEMBER",
    "SIGNATURE_MEMBER",
    "SOURCE_LAYOUTS",
    "SOURCE_LUXOS_NVDATA_ROOTFS",
    "SOURCE_STOCK_BBCTRL",
    "STAGE1_MEMBER",
    "bb_first_install_source_facts",
    "bb_nand_first_install_contract",
    "canonical_bb_first_install_source",
    "canonical_bb_first_install_target",
    "inspect_am3_bb_nand_capsule",
    "plan_am3_bb_nand_first_install",
]

CAPSULE_SCHEMA = "dcentos.am3_bb_nand_first_install.v1"
CAPSULE_PACKAGE_TYPE = "am3_bb_nand_transition"

# The single transition mechanism this lane types: DCENT kernel+rootfs
# written into the large nvdata MTD (mtd11) window, factory kernel (mtd7)
# and factory recovery rootfs (mtd8) preserved as the rollback rail, boot
# selection moved by a backed-up bootenv patch. This is the industry-
# proven BB install shape observed in the held competitor corpus (one
# image in the nvdata window; nothing else touched).
MECHANISM_NVDATA_KERNEL_WINDOW = "nvdata_kernel_window"

# Bitmain stock BB18 control board: 12-partition BBCtrl NAND (SPL ×4,
# u-boot, bootenv, fdt, kernel, root/recovery, config, sig, nvdata).
# Layout known from held vendor media + boot-chain research; live
# /proc/mtd confirmation is a plan preflight, not an assumption.
SOURCE_STOCK_BBCTRL = "stock-bbctrl-12part"
# LuxOS BB dialect, live-proven on lab unit: mtd7 kernel (5 MiB), mtd8 root
# (20 MiB, untouched factory recovery), mtd11 nvdata (96 MiB, ACTIVE
# LuxOS JFFS2 rootfs — the window the transition overwrites).
SOURCE_LUXOS_NVDATA_ROOTFS = "luxos-bb-nvdata-rootfs"

MANIFEST_MEMBER = "manifest.json"
SIGNATURE_MEMBER = "MANIFEST.sig"
STAGE1_MEMBER = "transition/stage1.sh"

BB_NAND_TARGET = "am3-bb-s19jpro"

_TARGET_ALIASES = {
    "am3-bb-s19jpro": "am3-bb-s19jpro",
    "am3-bb": "am3-bb-s19jpro",
    "s19jpro-bb": "am3-bb-s19jpro",
}


@dataclass(frozen=True)
class _SourceSpec:
    label: str
    layout_expectation: str
    nvdata_mtd: str
    preserved_mtds: tuple[str, ...]
    dialect_proven: bool
    dialect_note: str


_SOURCES: dict[str, _SourceSpec] = {
    SOURCE_STOCK_BBCTRL: _SourceSpec(
        label="Bitmain stock BB18 (12-partition BBCtrl NAND)",
        layout_expectation=(
            "mtd7 kernel 5 MiB @0x280000, mtd8 root 20 MiB @0x800000 "
            "(factory recovery), mtd11 nvdata 96 MiB @0x2000000 — every "
            "label/offset/size pinned from the stock dtb "
            "gpmc/nand@0,0 fixed-partitions (128 MiB total); match the "
            "live /proc/mtd capture mechanically before any mechanism "
            "runs (`dcent stock-nand-writer match --family bb`)"
        ),
        nvdata_mtd="mtd11",
        preserved_mtds=("mtd7", "mtd8"),
        dialect_proven=True,
        dialect_note=(
            "layout DECODED 2026-08-15 from the held sd2nand-BBCtrl "
            "stock (dtb fixed-partitions; see antminer-stock/s19jpro/"
            "README.md + core/stock_nand_writer_contract.py); the live "
            "/proc/mtd capture on the exact unit is still a mandatory "
            "preflight (fail closed on any mismatch)"
        ),
    ),
    SOURCE_LUXOS_NVDATA_ROOTFS: _SourceSpec(
        label="LuxOS BB (nvdata rootfs dialect, live-proven on lab unit)",
        layout_expectation=(
            "mtd7 kernel 5 MiB, mtd8 root 20 MiB (untouched factory "
            "recovery), mtd11 nvdata 96 MiB carrying the ACTIVE LuxOS "
            "JFFS2 rootfs — the transition overwrites mtd11 only"
        ),
        nvdata_mtd="mtd11",
        preserved_mtds=("mtd7", "mtd8"),
        dialect_proven=True,
        dialect_note=(
            "live /proc/mtd evidence from the lab unit unit "
            "(reference_am3_bb_luxos_79_nand_layout): LuxOS itself "
            "boots its rootfs from mtd11, proving the nvdata window "
            "hosts a bootable OS on this exact board class"
        ),
    ),
}

SOURCE_LAYOUTS = frozenset(_SOURCES)


def _canonical_target(target: str) -> str:
    key = target.strip().lower()
    if key not in _TARGET_ALIASES:
        raise ValueError(
            f"unknown BB NAND first-install board target: {target!r} "
            f"(known: {BB_NAND_TARGET}, am3-bb, s19jpro-bb)"
        )
    return _TARGET_ALIASES[key]


def _canonical_source(source: str) -> str:
    key = source.strip().lower()
    if key not in _SOURCES:
        raise ValueError(
            f"unknown BB NAND first-install source layout: {source!r} "
            f"(known: {', '.join(sorted(_SOURCES))})"
        )
    return key


# Public canonicalizers/source facts so the firmware-side capsule builder
# (dcentos/scripts/build_am3_bb_nand_capsule.py) and other
# consumers never touch the private names above (the same contract the
# am2 XIL lane established for its builder).


def canonical_bb_first_install_target(target: str) -> str:
    return _canonical_target(target)


def canonical_bb_first_install_source(source: str) -> str:
    return _canonical_source(source)


def bb_first_install_source_facts(source: str) -> dict:
    key = _canonical_source(source)
    spec = _SOURCES[key]
    return {
        "source_layout": key,
        "label": spec.label,
        "transition_mechanism": MECHANISM_NVDATA_KERNEL_WINDOW,
        "nvdata_mtd": spec.nvdata_mtd,
        "preserved_mtds": list(spec.preserved_mtds),
        "dialect_proven": spec.dialect_proven,
        "dialect_note": spec.dialect_note,
    }


# --- the typed capsule contract -------------------------------------------------


def bb_nand_first_install_contract() -> dict:
    """The exact contract a DCENT BB NAND transition capsule must satisfy.

    The firmware project builds against it,
    :func:`inspect_am3_bb_nand_capsule` enforces it, and no BB persistent
    write lane may open before a capsule passes it.
    """

    return {
        "kind": "am3_bb_nand_first_install_capsule_contract",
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
        "transition_mechanism": (
            f"{MECHANISM_NVDATA_KERNEL_WINDOW}: write the DCENT kernel+"
            "rootfs image into the nvdata MTD window (mtd11) after "
            "flash_erase of that partition ONLY; preserve the factory "
            "kernel (mtd7) and the factory recovery rootfs (mtd8) as the "
            "rollback rail; move boot selection with a backed-up bootenv "
            "patch. The industry-proven BB install shape (held "
            "competitor corpus)."
        ),
        "boot_env_policy": (
            "BB stock ships NO fw_setenv; the env patch is a full-"
            "partition image write (U-Boot env CRC header) to the bootenv "
            "MTD, only after a verified full-partition SHA-256 backup. "
            "Raw env writes are vendor-observed on this board class "
            "(LuxOS uninstall raw-writes the env partition). This is the "
            "documented AM335x exception to the AM2 fw_setenv-only "
            "doctrine — different SoC/NAND controller (BCH-8 GPMC NAND, "
            "not the AM2 pl35x weak-ECC env that was bricked twice)"
        ),
        "manifest_fields": {
            "schema": CAPSULE_SCHEMA,
            "package_type": CAPSULE_PACKAGE_TYPE,
            "version": "non-empty version string",
            "board_target": f"{BB_NAND_TARGET} (aliases am3-bb, s19jpro-bb)",
            "accepted_source_layouts": (
                "non-empty list from "
                + ", ".join(sorted(_SOURCES))
                + " (one capsule may accept both BB dialects — the "
                "nvdata-window mechanism is identical for each; the "
                "stage1 preflight selects the exact layout on-target)"
            ),
            "transition_mechanism": MECHANISM_NVDATA_KERNEL_WINDOW,
            "post_install_artifact": (
                "the DCENT_OS BB artifact the capsule converges to (the "
                "sdcard payload family, e.g. "
                "dcentos-am3-bb-s19jpro-sdcard-<version>.tar)"
            ),
            "migration_scope": (
                "declared persistent-state migration (serial/config/pool "
                "state inventory); 'none' must be explicit, never omitted"
            ),
            "checksums": "member name → sha256 hex, covering every payload member",
        },
        "required_members": (
            f"manifest.json, MANIFEST.sig, {STAGE1_MEMBER} (the nohup-safe "
            "on-target transition script), plus the kernel/rootfs payload "
            "members the manifest declares"
        ),
        "naming_convention": "DCENT_FIRSTINSTALL_BB3_S19jPro_<version>.tar.gz",
        "anti_forgery": (
            "unsigned, placeholder-key, self-certified, or "
            "contract-mismatched capsules never yield capsule_ready"
        ),
        "precedent_not_authority": (
            "the documented competitor network BB install (mtd11 nvdata "
            "window, mtd8 preserved) and VNish's BB NAND installers prove "
            "the lane shape is real; they authorize no DCENT bytes"
        ),
    }


# --- offline capsule verifier ----------------------------------------------------


@dataclass(frozen=True)
class Am3BbNandCapsuleReport:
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


def inspect_am3_bb_nand_capsule(
    capsule_path: Union[str, os.PathLike],
) -> Am3BbNandCapsuleReport:
    """Offline verdict for a candidate BB NAND transition capsule.

    Verdicts: ``capsule_ready`` / ``capsule_missing`` / ``capsule_unreadable``
    / ``capsule_manifest_invalid`` / ``capsule_signature_untrusted`` /
    ``capsule_contract_mismatch`` / ``capsule_checksum_mismatch``.
    """

    path = Path(capsule_path)
    if path.is_symlink() or not path.is_file():
        return Am3BbNandCapsuleReport(
            verdict="capsule_missing",
            capsule_path=str(path),
            failures=("capsule file is missing (or not a regular file)",),
        )

    files, sha256, size = _read_capsule_members(path)
    if not files:
        return Am3BbNandCapsuleReport(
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
        return Am3BbNandCapsuleReport(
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
        return Am3BbNandCapsuleReport(
            verdict="capsule_manifest_invalid",
            capsule_path=str(path),
            failures=(f"{MANIFEST_MEMBER} is not valid UTF-8 JSON: {exc}",),
            capsule_sha256=sha256,
            capsule_bytes=size,
            members=tuple(sorted(files)),
        )
    if not isinstance(manifest, dict):
        return Am3BbNandCapsuleReport(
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
            f"manifest board_target is not the BB NAND first-install target: {board_target!r}"
        )
    if mechanism != MECHANISM_NVDATA_KERNEL_WINDOW:
        failures.append(
            f"transition_mechanism must be {MECHANISM_NVDATA_KERNEL_WINDOW} "
            f"(got {mechanism!r})"
        )
    if not accepted:
        failures.append(
            "accepted_source_layouts is missing, empty, or not a list of strings"
        )
    else:
        for layout in accepted:
            if layout not in _SOURCES:
                failures.append(f"accepted_source_layouts entry is unknown: {layout!r}")

    declared = _field("checksums")
    checksums: dict[str, str] = (
        declared if isinstance(declared, dict) else {}
    )
    payload_members = sorted(set(files) - {MANIFEST_MEMBER, SIGNATURE_MEMBER})
    if not isinstance(declared, dict):
        failures.append("manifest checksums is missing or not an object")
    else:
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
    if STAGE1_MEMBER not in files:
        failures.append(
            f"{STAGE1_MEMBER} is required (the single-mechanism contract)"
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

    return Am3BbNandCapsuleReport(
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


# BB has no access problem at all (stock SSH miner:miner + 22322 root),
# so the alternatives are about SEQUENCING and proof order, not access
# (operator challenge 2026-08-14: "find all the ways").
_ALTERNATIVE_LANES = (
    {
        "lane": "nand-first-cold-boot-witness",
        "shape": (
            "on a bench unit with triple rollback (full-NAND backup + "
            "mtd8 factory recovery + bootenv backup), the FIRST DCENT_OS "
            "BB cold boot may happen via the NAND lane itself instead of "
            "the SD card — the ePIC-proven install shape doubles as the "
            "witness"
        ),
        "missing": (
            "policy: the staged ladder currently requires the SD witness "
            "first (reversible without touching the unit); flipping the "
            "order is an operator call, and the NAND writer + capsule "
            "must exist either way"
        ),
    },
    {
        "lane": "stock-unlock-foothold-then-nand",
        "shape": (
            "if stock SSH is ever found closed on a BB unit, the "
            "per-stock-label BMU rail (Bitmain's update surface is "
            "board-uniform — one payload family spans XIL/AML/CV/BB) "
            "re-opens the network path; VNish ships a BB NAND installer "
            "(Dec-2025) proving the rail lands on BB"
        ),
        "missing": (
            "the per-label foothold payloads (silk-rope class, clean-room "
            "from the held stock corpus) — normally NOT needed on BB "
            "because stock SSH + 22322 already solve access"
        ),
    },
)


# --- staged first-install plan ---------------------------------------------------


@dataclass(frozen=True)
class Am3BbNandFirstInstallStage:
    order: int
    name: str
    state: str
    plan_command: str
    gate: str

    def to_dict(self) -> dict:
        return asdict(self)


_SOURCE_PREFLIGHT = {
    SOURCE_STOCK_BBCTRL: (
        "live /proc/mtd capture on the exact unit must match the 12-part "
        "BBCtrl stock layout (kernel mtd7, factory recovery mtd8, nvdata "
        "mtd11) mechanically — `dcent stock-nand-writer match --family "
        "bb --proc-mtd <capture>` — fail closed on any mismatch",
        "root shell on the exact unit (stock SSH miner:miner + the 22322 "
        "privesc lane; UART J1 otherwise)",
        "stock dropbear 2018.76 has NO SFTP — payload transfer is "
        "cat|base64 over the exec channel",
        "on-target transition dry-run on read-only mounts before any write",
    ),
    SOURCE_LUXOS_NVDATA_ROOTFS: (
        "live /proc/mtd capture must match the lab unit-proven LuxOS dialect "
        "(mtd7 kernel 5 MiB, mtd8 root 20 MiB untouched, mtd11 nvdata "
        "96 MiB active rootfs)",
        "root shell on the exact unit (LuxOS SSH policy)",
        "mtd11 overwrites the ACTIVE LuxOS rootfs — the unit leaves LuxOS "
        "the moment the window write commits; rollback is the mtd8 "
        "factory recovery + the backed-up bootenv, nothing else",
        "on-target transition dry-run on read-only mounts before any write",
    ),
}


@dataclass(frozen=True)
class Am3BbNandFirstInstallPlan:
    kind: str = "am3_bb_nand_first_install_plan"
    board_target: str = BB_NAND_TARGET
    model: str = "Antminer S19j Pro (AM335x BeagleBone)"
    source_layout: str = ""
    source_label: str = ""
    transition_mechanism: str = MECHANISM_NVDATA_KERNEL_WINDOW
    nvdata_mtd: str = ""
    preserved_mtds: tuple[str, ...] = ()
    layout_expectation: str = ""
    dialect_proven: bool = True
    dialect_note: str = ""
    env_flip_policy: str = (
        "BB ships no fw_setenv: the bootenv patch is a full-partition "
        "U-Boot env image (CRC header) written only after a verified "
        "full-partition SHA-256 backup. Vendor-observed on this board "
        "class (LuxOS uninstall raw-writes the env partition); this is "
        "the documented AM335x exception to the AM2 fw_setenv-only "
        "doctrine (BCH-8 GPMC NAND, not pl35x weak-ECC)"
    )
    expected_capsule: str = "DCENT_FIRSTINSTALL_BB3_S19jPro_<version>.tar.gz"
    capsule: Optional[dict] = None
    alternatives: tuple[dict[str, str], ...] = ()
    preflight: tuple[str, ...] = ()
    stages: tuple[Am3BbNandFirstInstallStage, ...] = field(default_factory=tuple)
    blockers: tuple[str, ...] = ()
    precedent_note: str = (
        "a production competitor network-installer writes the BB nvdata "
        "MTD window with factory recovery preserved, and VNish ships BB "
        "NAND installers — both prove the lane shape; neither authorizes "
        "DCENT bytes"
    )
    live_executor: str = "not_built"
    plan_only: bool = True
    authorizes_execution: bool = False
    persistent_write_authorized: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "plan_only"
    proof_scope: str = "local-am3-bb-nand-first-install-plan-only"

    def to_dict(self) -> dict:
        return asdict(self)


def plan_am3_bb_nand_first_install(
    board_target: str,
    source_layout: str,
    capsule_path: Optional[Union[str, os.PathLike]] = None,
) -> Am3BbNandFirstInstallPlan:
    """Offline staged plan for the BB S19j Pro NAND OTA first install.

    Fail-closed: unknown targets/layouts raise; without a verified capsule
    the plan enumerates exactly what is missing and authorizes nothing.
    The SD cold-boot witness is stage 1 in every plan — DCENT_OS has never
    cold-booted on BB metal, so no NAND lane may stage ahead of it.
    """

    target = _canonical_target(board_target)
    source = _canonical_source(source_layout)
    spec = _SOURCES[source]

    capsule_report = (
        inspect_am3_bb_nand_capsule(capsule_path) if capsule_path else None
    )
    capsule_state = capsule_report.verdict if capsule_report else "capsule_not_published"

    blockers: list[str] = [
        "no live BB NAND executor exists; this plan authorizes no device "
        "contact and no write",
        "DCENT_OS on BB has NEVER cold-booted: the SD witness (stage 1) "
        "must precede every NAND stage",
        "the hardware-enablement matrix keeps persistent_update_allowed="
        "false for am3-bb-s19jpro — the policy flip is a firmware-project "
        "decision that may only follow the SD witness + recovery proofs",
        "the witnessed capstone (live NAND install + witnessed boot + "
        "witnessed MANUAL rollback via mtd8 factory recovery) must precede "
        "any promotion beyond lab",
    ]
    if capsule_state != "capsule_ready":
        blockers.append(
            f"first-install capsule state is {capsule_state}: publish a "
            f"capsule satisfying the typed contract "
            f"(DCENT_FIRSTINSTALL_BB3_S19jPro_<version>.tar.gz) and pass "
            f"`dcent bb-nand-first-install inspect` first"
        )
    else:
        capsule_sources = (
            capsule_report.accepted_source_layouts if capsule_report else ()
        )
        if source not in capsule_sources:
            blockers.append(
                "capsule does not accept this source layout "
                f"({source}); accepted: {', '.join(capsule_sources)}"
            )

    contract_state = (
        "satisfied" if capsule_state == "capsule_ready" else f"blocked ({capsule_state})"
    )
    dry_run_state = (
        "ready_for_operator" if capsule_state == "capsule_ready" else "blocked_by_capsule"
    )
    stages = (
        Am3BbNandFirstInstallStage(
            order=1,
            name="SD cold-boot witness",
            state="blocked_until_witnessed",
            plan_command=(
                "dcent sdcard install --board-target am3-bb-s19jpro --dry-run"
            ),
            gate=(
                "a completed DCENT_OS BB SD image must cold-boot DCENT_OS "
                "on BB metal (witnessed) BEFORE any NAND stage — the OS "
                "itself is unproven on this board until then"
            ),
        ),
        Am3BbNandFirstInstallStage(
            order=2,
            name="capsule contract",
            state=contract_state,
            plan_command=(
                "dcent bb-nand-first-install inspect --capsule "
                "<DCENT_FIRSTINSTALL_BB3_S19jPro_<version>.tar.gz>"
            ),
            gate=(
                "operator-Ed25519-signed, versioned transition capsule "
                "passes the typed contract (the competitor/VNish industry "
                "precedent is not authority)"
            ),
        ),
        Am3BbNandFirstInstallStage(
            order=3,
            name="live layout capture",
            state="ready_for_operator",
            plan_command="dcent probe <ip> --deep",
            gate=(
                "exact /proc/mtd capture on the target unit matches a "
                "proven BB dialect (fail closed on unknown layouts); part "
                "of the same read-only preflight pass"
            ),
        ),
        Am3BbNandFirstInstallStage(
            order=4,
            name="full-NAND backup + restore proof",
            state="ready_for_operator",
            plan_command="dcent backup nand <ip> --artifact-dir <dir>",
            gate=(
                "full-NAND backup of every MTD partition with SHA-256 "
                "readback AND a proven restore (the am3_bb_nand_backup "
                "plan/execute tooling) before any write; mtd8 factory "
                "recovery is the rollback rail and is never written"
            ),
        ),
        Am3BbNandFirstInstallStage(
            order=5,
            name="dry-run",
            state=dry_run_state,
            plan_command=(
                f"dcent bb-nand-first-install plan --board-target {target} "
                f"--source {source} --capsule <path>"
            ),
            gate=(
                "every stage gate green and operator-reviewed with the "
                "capsule attached; still zero device contact"
            ),
        ),
        Am3BbNandFirstInstallStage(
            order=6,
            name="witnessed capstone",
            state="operator_gated_executor_not_built",
            plan_command="(no live executor exists — build only after stages 1-5)",
            gate=(
                "operator-authorized live NAND install on a bench unit "
                "with witnessed boot health AND witnessed manual rollback "
                "through the mtd8 factory recovery + backed-up bootenv"
            ),
        ),
    )

    return Am3BbNandFirstInstallPlan(
        board_target=target,
        source_layout=source,
        source_label=spec.label,
        nvdata_mtd=spec.nvdata_mtd,
        preserved_mtds=spec.preserved_mtds,
        layout_expectation=spec.layout_expectation,
        dialect_proven=spec.dialect_proven,
        dialect_note=spec.dialect_note,
        capsule=capsule_report.to_dict() if capsule_report else None,
        alternatives=_ALTERNATIVE_LANES,
        preflight=_SOURCE_PREFLIGHT[source],
        stages=stages,
        blockers=tuple(blockers),
    )
