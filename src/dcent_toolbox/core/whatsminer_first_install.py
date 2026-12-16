# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Typed contract + offline verifier + staged plan for the MicroBT
Whatsminer CB6/H616 first-install lane (wave W-WM3 of the Whatsminer
stock→DCENT_OS install coverage roadmap, mirroring the am2/BB
first-install capsule discipline).

Why this module exists: the Whatsminer campaign has typed its lanes
(W-WM1 ``whatsminer-avenues``) and its source/container dialects (W-WM2
``whatsminer-dialect``), but no DCENT first-install artifact contract
exists. Every industry precedent says the rails are real — MicroBT's
own CHIPSENIMA SD program, the incumbent kit's IMAGEWTY SD flash (full
custom firmware, plaintext rootfs, on exactly the CB6 board class), and
MicroBT's own ``update_firmware`` OTA rail — yet none of that
authorizes DCENT bytes. This module makes the gap TYPED so the lane is
buildable the moment the firmware-side phases land:

* :func:`whatsminer_first_install_contract` — the exact manifest/member/
  signature/mechanism contract a DCENT Whatsminer first-install capsule
  must satisfy (``dcentos.whatsminer_first_install.v1``).
* :func:`inspect_whatsminer_first_install_capsule` — offline verdict for
  a candidate capsule (Ed25519 ``MANIFEST.sig`` against the pinned
  D-Central release key, the same authority as sysupgrade/am2/BB
  capsules).
* :func:`plan_whatsminer_first_install` — the staged ladder with the
  Phase-0 UART recon witness as stage 1 (the single unblock for every
  CB6 lane), every blocker named.

Unlike the BB lane there is deliberately NO on-target ``stage1.sh``
member: current CB6 stock removed SSH and the BTMiner API exposes no
shell, so the writers are host-side (SD burn-image builders) or API
pushes. Each capsule carries exactly ONE install mechanism from the
typed menu (the container-strategy fork is a Phase-0-informed decision,
recorded as stage 2 of the ladder), and its ``container_dialects``
field must match the dialect vocabulary pinned by W-WM2.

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
from dcent_toolbox.core.whatsminer_source_dialect import (
    DIALECT_CHIPSENIMA_SD,
    DIALECT_IMAGEWTY_SD,
    DIALECT_STOCK_GEN2B,
)

__all__ = [
    "CAPSULE_PACKAGE_TYPE",
    "CAPSULE_SCHEMA",
    "MANIFEST_MEMBER",
    "MECHANISMS",
    "MECHANISM_API_UPDATE_FIRMWARE",
    "MECHANISM_SD_CHIPSENIMA",
    "MECHANISM_SD_IMAGEWTY",
    "SIGNATURE_MEMBER",
    "SOURCE_DIALECTS",
    "SOURCE_INCUMBENT_ASICDIP",
    "SOURCE_STOCK_CB6",
    "WM_FIRST_INSTALL_TARGET",
    "canonical_whatsminer_first_install_source",
    "canonical_whatsminer_first_install_target",
    "inspect_whatsminer_first_install_capsule",
    "mechanism_container_dialects",
    "plan_whatsminer_first_install",
    "whatsminer_first_install_contract",
    "whatsminer_first_install_source_facts",
    "whatsminer_install_mechanism_facts",
]

CAPSULE_SCHEMA = "dcentos.whatsminer_first_install.v1"
CAPSULE_PACKAGE_TYPE = "whatsminer_first_install"

# The CB6/H616 control-board class (M50/M60/M70 series) — the only
# Whatsminer generation the dcentos-whatsminer firmware project targets.
WM_FIRST_INSTALL_TARGET = "cb6-h616"

_TARGET_ALIASES = {
    "cb6-h616": "cb6-h616",
    "cb6": "cb6-h616",
    "h616": "cb6-h616",
    "whatsminer-cb6": "cb6-h616",
}

# --- install mechanisms (ONE per capsule; the fork is stage 2 of the ladder)

MECHANISM_SD_CHIPSENIMA = "sd_chipsenima_burn_image"
MECHANISM_SD_IMAGEWTY = "sd_imagewty_burn_image"
MECHANISM_API_UPDATE_FIRMWARE = "api_update_firmware_push"
MECHANISMS = frozenset(
    {MECHANISM_SD_CHIPSENIMA, MECHANISM_SD_IMAGEWTY, MECHANISM_API_UPDATE_FIRMWARE}
)


@dataclass(frozen=True)
class _MechanismSpec:
    label: str
    container_dialects: tuple[str, ...]
    writer: str
    note: str


_MECHANISM_SPECS: dict[str, _MechanismSpec] = {
    MECHANISM_SD_CHIPSENIMA: _MechanismSpec(
        label="DCENT-built CHIPSENIMA_v1.0 SD burn image (MicroBT's own SD program rail)",
        container_dialects=(DIALECT_CHIPSENIMA_SD,),
        writer=(
            "host-side CHIPSENIMA packer (Phase-1 firmware tooling, "
            "SD_CARD_BUILD_PLAN.md §12) builds the .ima; the operator "
            "burns the SD card and the miner's own boot program consumes "
            "it"
        ),
        note=(
            "MicroBT's own SD program flashes through this exact rail "
            "(CHIPSENIMA_v1.0 fully decoded: 26-entry dual p2/p2_stock "
            "table, CRC32 per entry, fail-safe checksum reject that keeps "
            "NAND firmware on a corrupt image)"
        ),
    ),
    MECHANISM_SD_IMAGEWTY: _MechanismSpec(
        label="Allwinner IMAGEWTY SD image (PhoenixCard-class writer)",
        container_dialects=(DIALECT_IMAGEWTY_SD,),
        writer=(
            "host-side IMAGEWTY image writer + PhoenixCard-class SD burn; "
            "no on-target code runs during the flash"
        ),
        note=(
            "the incumbent third-party ecosystem (ASICDip; vnish.farm "
            "redistributes the identical kit) flashes a FULL custom "
            "firmware with plaintext rootfs on exactly this board class "
            "through this rail — empirical proof the SD rail accepts "
            "third-party content"
        ),
    ),
    MECHANISM_API_UPDATE_FIRMWARE: _MechanismSpec(
        label="BTMiner API update_firmware push (V2 tcp/4028, V3 tcp/4433)",
        container_dialects=(DIALECT_STOCK_GEN2B,),
        writer=(
            "the toolbox pushes an updater-accepted container over the "
            "BTMiner API rail (both protocol backends already shipped; "
            "the LuCI web upgrade page and WhatsMinerTool ride the same "
            "rail)"
        ),
        note=(
            "requires an updater-accepted container: the Phase-0 LUKS "
            "master-key extraction (Strategy B, a stock-shaped Gen-2b "
            "upgrade .bin — held evidence says the LUKS key is shared "
            "per board variant, so one extraction serves a variant) or a "
            "DCENT-owned container acceptance strategy; DCENT encryption "
            "must stay customer-rotatable — never inherit MicroBT's "
            "customer-locked eFuse trap"
        ),
    ),
}


def _canonical_mechanism(mechanism: str) -> str:
    key = mechanism.strip().lower()
    if key not in _MECHANISM_SPECS:
        raise ValueError(
            f"unknown Whatsminer first-install mechanism: {mechanism!r} "
            f"(known: {', '.join(sorted(_MECHANISM_SPECS))})"
        )
    return key


def mechanism_container_dialects(mechanism: str) -> tuple[str, ...]:
    """The pinned container-dialect vocabulary one mechanism targets."""
    return _MECHANISM_SPECS[_canonical_mechanism(mechanism)].container_dialects


def whatsminer_install_mechanism_facts(mechanism: str) -> dict:
    key = _canonical_mechanism(mechanism)
    spec = _MECHANISM_SPECS[key]
    return {
        "mechanism": key,
        "label": spec.label,
        "container_dialects": list(spec.container_dialects),
        "writer": spec.writer,
        "note": spec.note,
    }


# --- source dialects (the live-unit state being installed over) ---------------


@dataclass(frozen=True)
class _SourceSpec:
    label: str
    dialect_proven: bool
    dialect_note: str
    access_note: str


_SOURCES: dict[str, _SourceSpec] = {
    "stock-cb6-h616": _SourceSpec(
        label="MicroBT stock, CB6/H616 (M50/M60/M70 series; Gen-2b era)",
        dialect_proven=True,
        dialect_note=(
            "typed from the held 2025 H616 stock RE "
            "(research/whatsminer/STOCK_2025_H616_RE.md): "
            "the current CB6 stock container generation is the "
            "single-SoC A/B Gen-2b (magic 0xAE640A3F, chained AES, "
            "eFuse-bound)"
        ),
        access_note=(
            "SSH removed on current stock (older builds shipped the "
            "UID-0 'micro' user): there is no shell foothold; the BTMiner "
            "write API is the only network rail"
        ),
    ),
    "incumbent-asicdip-flashed": _SourceSpec(
        label="Incumbent third-party kit flashed (ASICDip; vnish.farm redistribution)",
        dialect_proven=True,
        dialect_note=(
            "held RE (WAVE3_VNISH_WM_1_6_0_1_RE.md, byte-verified): "
            "incumbent-flashed units are file-tree-indistinguishable from "
            "stock except the btminer ELF; their kit is precedent, never "
            "authority, and never copied into shipping code"
        ),
        access_note=(
            "plaintext rootfs + the write API stays enabled — the easiest "
            "first OTA candidate once the DCENT_OS build exists"
        ),
    ),
}

SOURCE_STOCK_CB6 = "stock-cb6-h616"
SOURCE_INCUMBENT_ASICDIP = "incumbent-asicdip-flashed"
SOURCE_DIALECTS = frozenset(_SOURCES)


def _canonical_target(target: str) -> str:
    key = target.strip().lower()
    if key not in _TARGET_ALIASES:
        raise ValueError(
            f"unknown Whatsminer first-install board target: {target!r} "
            f"(known: {WM_FIRST_INSTALL_TARGET}, cb6, h616, whatsminer-cb6)"
        )
    return _TARGET_ALIASES[key]


def _canonical_source(source: str) -> str:
    key = source.strip().lower()
    if key not in _SOURCES:
        raise ValueError(
            f"unknown Whatsminer first-install source dialect: {source!r} "
            f"(known: {', '.join(sorted(_SOURCES))})"
        )
    return key


# Public canonicalizers/fact helpers so the firmware-side capsule builder
# (dcentos-whatsminer/tools/build_whatsminer_first_install_capsule.py)
# and other consumers never touch the private names above (the same
# contract the am2 XIL and BB lanes established for their builders).


def canonical_whatsminer_first_install_target(target: str) -> str:
    return _canonical_target(target)


def canonical_whatsminer_first_install_source(source: str) -> str:
    return _canonical_source(source)


def whatsminer_first_install_source_facts(source: str) -> dict:
    key = _canonical_source(source)
    spec = _SOURCES[key]
    return {
        "source_dialect": key,
        "label": spec.label,
        "dialect_proven": spec.dialect_proven,
        "dialect_note": spec.dialect_note,
        "access_note": spec.access_note,
    }


MANIFEST_MEMBER = "manifest.json"
SIGNATURE_MEMBER = "MANIFEST.sig"

# --- the typed capsule contract ------------------------------------------------


def whatsminer_first_install_contract() -> dict:
    """The exact contract a DCENT Whatsminer first-install capsule must
    satisfy.

    The firmware project builds against it,
    :func:`inspect_whatsminer_first_install_capsule` enforces it, and no
    Whatsminer persistent-write lane may open before a capsule passes it.
    """

    return {
        "kind": "whatsminer_first_install_capsule_contract",
        "schema": CAPSULE_SCHEMA,
        "package_type": CAPSULE_PACKAGE_TYPE,
        "board_target": f"{WM_FIRST_INSTALL_TARGET} (aliases cb6, h616, whatsminer-cb6)",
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
        "install_mechanisms": {
            mechanism: whatsminer_install_mechanism_facts(mechanism)
            for mechanism in sorted(_MECHANISM_SPECS)
        },
        "mechanism_selection": (
            "ONE mechanism per capsule (install_mechanism is single-valued): "
            "the container-strategy fork — stock-shaped Gen-2b OTA container "
            "vs DCENT-owned SD image — is a Phase-0-informed decision, not a "
            "per-unit runtime choice"
        ),
        "no_on_target_stage1": (
            "unlike the am2/BB lanes there is NO transition/stage1.sh "
            "member: current CB6 stock removed SSH and the BTMiner API "
            "exposes no shell, so the writers are host-side SD image "
            "builders or API pushes"
        ),
        "container_dialects_rule": (
            "manifest container_dialects must equal exactly the dialect "
            "vocabulary the declared mechanism targets (the W-WM2 "
            "classification vocabulary): "
            + "; ".join(
                f"{mechanism} -> {', '.join(spec.container_dialects)}"
                for mechanism, spec in sorted(_MECHANISM_SPECS.items())
            )
        ),
        "manifest_fields": {
            "schema": CAPSULE_SCHEMA,
            "package_type": CAPSULE_PACKAGE_TYPE,
            "version": "non-empty version string",
            "board_target": WM_FIRST_INSTALL_TARGET,
            "accepted_source_dialects": (
                "non-empty list from "
                + ", ".join(sorted(_SOURCES))
                + " (one capsule may accept both source dialects — the "
                "mechanism is identical for each; provenance of the exact "
                "unit is confirmed from held artifacts, never from the API)"
            ),
            "install_mechanism": (
                "exactly one of "
                + ", ".join(sorted(_MECHANISM_SPECS))
            ),
            "container_dialects": (
                "exactly the mechanism's pinned dialect tuple (see "
                "container_dialects_rule)"
            ),
            "post_install_artifact": (
                "the DCENT_OS Whatsminer artifact the capsule converges to "
                "(the burn-image family, e.g. "
                "dcentos-cb6-h616-sd-<version>.ima)"
            ),
            "migration_scope": (
                "declared persistent-state migration (serial/config/pool "
                "state inventory); 'none' must be explicit, never omitted"
            ),
            "checksums": "member name → sha256 hex, covering every payload member",
        },
        "required_members": (
            "manifest.json, MANIFEST.sig, and at least one declared "
            "payload member (the DCENT_OS payload set the mechanism's "
            "writer consumes — exact member names are pinned when the "
            "Phase-1 CHIPSENIMA/IMAGEWTY packer lands, W-WM4)"
        ),
        "naming_convention": "DCENT_FIRSTINSTALL_CB6_Whatsminer_<version>.tar.gz",
        "anti_forgery": (
            "unsigned, placeholder-key, self-certified, or "
            "contract-mismatched capsules never yield capsule_ready"
        ),
        "precedent_not_authority": (
            "MicroBT's own SD program and OTA rail, and the incumbent "
            "kit's IMAGEWTY SD flash, prove the rails accept third-party "
            "content on this board class; they authorize no DCENT bytes "
            "and none of the incumbent artifacts are copied into "
            "shipping code"
        ),
    }


# --- offline capsule verifier ----------------------------------------------------


@dataclass(frozen=True)
class WhatsminerFirstInstallCapsuleReport:
    verdict: str
    capsule_path: str
    failures: tuple[str, ...] = ()
    capsule_sha256: str = ""
    capsule_bytes: int = 0
    board_target: str = ""
    version: str = ""
    install_mechanism: str = ""
    container_dialects: tuple[str, ...] = ()
    accepted_source_dialects: tuple[str, ...] = ()
    post_install_artifact: str = ""
    migration_scope: str = ""
    members: tuple[str, ...] = ()
    signature_state: str = ""
    device_contact: str = "none"
    network_contact: str = "none"
    persistent_write_authorized: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def inspect_whatsminer_first_install_capsule(
    capsule_path: Union[str, os.PathLike],
) -> WhatsminerFirstInstallCapsuleReport:
    """Offline verdict for a candidate Whatsminer first-install capsule.

    Verdicts: ``capsule_ready`` / ``capsule_missing`` / ``capsule_unreadable``
    / ``capsule_manifest_invalid`` / ``capsule_signature_untrusted`` /
    ``capsule_contract_mismatch`` / ``capsule_checksum_mismatch``.
    """

    path = Path(capsule_path)
    if path.is_symlink() or not path.is_file():
        return WhatsminerFirstInstallCapsuleReport(
            verdict="capsule_missing",
            capsule_path=str(path),
            failures=("capsule file is missing (or not a regular file)",),
        )

    files, sha256, size = _read_capsule_members(path)
    if not files:
        return WhatsminerFirstInstallCapsuleReport(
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
        return WhatsminerFirstInstallCapsuleReport(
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
        return WhatsminerFirstInstallCapsuleReport(
            verdict="capsule_manifest_invalid",
            capsule_path=str(path),
            failures=(f"{MANIFEST_MEMBER} is not valid UTF-8 JSON: {exc}",),
            capsule_sha256=sha256,
            capsule_bytes=size,
            members=tuple(sorted(files)),
        )
    if not isinstance(manifest, dict):
        return WhatsminerFirstInstallCapsuleReport(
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
    mechanism = str(_field("install_mechanism") or "")
    post_install = str(_field("post_install_artifact") or "")
    migration_scope = str(_field("migration_scope") or "")
    raw_sources = _field("accepted_source_dialects")
    accepted: tuple[str, ...] = ()
    if isinstance(raw_sources, list) and all(isinstance(item, str) for item in raw_sources):
        accepted = tuple(dict.fromkeys(raw_sources))
    raw_dialects = _field("container_dialects")
    declared_dialects: tuple[str, ...] = ()
    if isinstance(raw_dialects, list) and all(isinstance(item, str) for item in raw_dialects):
        declared_dialects = tuple(dict.fromkeys(raw_dialects))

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
            f"manifest board_target is not the Whatsminer first-install target: {board_target!r}"
        )
    if not accepted:
        failures.append(
            "accepted_source_dialects is missing, empty, or not a list of strings"
        )
    else:
        for dialect in accepted:
            if dialect not in _SOURCES:
                failures.append(f"accepted_source_dialects entry is unknown: {dialect!r}")

    canonical_mechanism = ""
    try:
        canonical_mechanism = _canonical_mechanism(mechanism)
    except ValueError:
        failures.append(
            f"install_mechanism must be one of {', '.join(sorted(_MECHANISM_SPECS))} "
            f"(got {mechanism!r})"
        )
    if canonical_mechanism:
        expected_dialects = _MECHANISM_SPECS[canonical_mechanism].container_dialects
        if not declared_dialects:
            failures.append(
                "container_dialects is missing, empty, or not a list of strings "
                f"(expected for {canonical_mechanism}: "
                f"{', '.join(expected_dialects)})"
            )
        elif set(declared_dialects) != set(expected_dialects):
            failures.append(
                f"container_dialects must be exactly {', '.join(expected_dialects)} "
                f"for mechanism {canonical_mechanism} (got "
                f"{', '.join(declared_dialects)})"
            )

    declared = _field("checksums")
    checksums: dict[str, str] = declared if isinstance(declared, dict) else {}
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
    if not payload_members:
        failures.append(
            "capsule carries no payload members (the manifest must declare "
            "the DCENT_OS payload set the mechanism's writer consumes)"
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

    return WhatsminerFirstInstallCapsuleReport(
        verdict=verdict,
        capsule_path=str(path),
        failures=tuple(failures),
        capsule_sha256=sha256,
        capsule_bytes=size,
        board_target=canonical_board,
        version=version,
        install_mechanism=canonical_mechanism,
        container_dialects=declared_dialects,
        accepted_source_dialects=accepted,
        post_install_artifact=post_install,
        migration_scope=migration_scope,
        members=tuple(sorted(files)),
        signature_state=signature_state,
    )


# --- operator-challenge alternatives ("find all the ways", 2026-08-15) ----------

_ALTERNATIVE_LANES = (
    {
        "lane": "fel-usb-recovery-rail",
        "shape": (
            "if the Phase-0 witness shows the eFuse secure config leaves "
            "the Allwinner BROM FEL mode open, sunxi-fel becomes the "
            "deterministic recovery rail — no SD writer and no "
            "updater-accepted container needed"
        ),
        "missing": (
            "the FEL-vs-eFuse answer itself: unknown until the "
            "secure-enable bit is read (Phase 0, stage 1)"
        ),
    },
    {
        "lane": "uart-console-first-install",
        "shape": (
            "the Phase-0 UART0 PH0/PH1 115200 console is itself a staging "
            "lane: once shell access is proven on the console, a first "
            "install could ride it instead of the SD or API rails"
        ),
        "missing": (
            "shell access through the console is unproven on current "
            "stock; the Phase-0 witness doubles as the proof"
        ),
    },
)


# --- staged first-install plan ---------------------------------------------------


@dataclass(frozen=True)
class WhatsminerFirstInstallStage:
    order: int
    name: str
    state: str
    plan_command: str
    gate: str

    def to_dict(self) -> dict:
        return asdict(self)


_SOURCE_PREFLIGHT = {
    SOURCE_STOCK_CB6: (
        "the BTMiner V2 (tcp/4028, AES-256-ECB token auth) and V3 "
        "(tcp/4433) backends are already implemented in the toolbox; "
        "update_firmware is the write rail — but this plan never calls it",
        "current stock removed SSH (older builds shipped the UID-0 'micro' "
        "user): there is no shell foothold for an on-target stage1",
        "live-unit source dialect is not-typeable-from-api-today (held RE: "
        "incumbent-flashed units are file-tree-indistinguishable from "
        "stock except the btminer ELF): confirm the exact source from the "
        "operator's held firmware files (dcent whatsminer-dialect), never "
        "from an API fingerprint",
    ),
    SOURCE_INCUMBENT_ASICDIP: (
        "the incumbent's rootfs is plaintext and the write API stays "
        "enabled — the easiest first OTA candidate once the DCENT_OS "
        "build exists (held RE)",
        "same not-typeable-from-api-today limit: provenance must come "
        "from the operator's held artifacts (the IMAGEWTY analyzer "
        "fingerprints their recovery image), not from the live API",
        "incumbent kit is precedent, not authority: their artifacts are "
        "never copied into shipping code",
    ),
}


@dataclass(frozen=True)
class WhatsminerFirstInstallPlan:
    kind: str = "whatsminer_first_install_plan"
    board_target: str = WM_FIRST_INSTALL_TARGET
    model: str = "MicroBT Whatsminer M50/M60/M70 series (CB6/H616)"
    source_dialect: str = ""
    source_label: str = ""
    dialect_proven: bool = True
    dialect_note: str = ""
    access_note: str = ""
    mechanisms: tuple[dict, ...] = ()
    expected_capsule: str = "DCENT_FIRSTINSTALL_CB6_Whatsminer_<version>.tar.gz"
    capsule: Optional[dict] = None
    alternatives: tuple[dict[str, str], ...] = ()
    preflight: tuple[str, ...] = ()
    stages: tuple[WhatsminerFirstInstallStage, ...] = field(default_factory=tuple)
    blockers: tuple[str, ...] = ()
    precedent_note: str = (
        "MicroBT's own SD program and update_firmware OTA rail, and the "
        "incumbent kit's IMAGEWTY SD flash on this exact board class, "
        "prove the lane shapes are real; none of it authorizes DCENT "
        "bytes"
    )
    live_executor: str = "not_built"
    plan_only: bool = True
    authorizes_execution: bool = False
    persistent_write_authorized: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "plan_only"
    proof_scope: str = "local-whatsminer-first-install-plan-only"

    def to_dict(self) -> dict:
        return asdict(self)


def plan_whatsminer_first_install(
    board_target: str,
    source_dialect: str,
    capsule_path: Optional[Union[str, os.PathLike]] = None,
) -> WhatsminerFirstInstallPlan:
    """Offline staged plan for the Whatsminer CB6/H616 first install.

    Fail-closed: unknown targets/dialects raise; without a verified
    capsule the plan enumerates exactly what is missing and authorizes
    nothing. The Phase-0 UART recon witness is stage 1 in every plan —
    it is the single unblock for every CB6 lane, so nothing may stage
    ahead of it.
    """

    target = _canonical_target(board_target)
    source = _canonical_source(source_dialect)
    spec = _SOURCES[source]

    capsule_report = (
        inspect_whatsminer_first_install_capsule(capsule_path) if capsule_path else None
    )
    capsule_state = capsule_report.verdict if capsule_report else "capsule_not_published"

    blockers: list[str] = [
        "no live Whatsminer executor exists; this plan authorizes no "
        "device contact and no write",
        "the Phase-0 UART recon witness has never run: the secure-enable "
        "bit, PMU identity, LUKS master key, and stock rootfs layout are "
        "unheld on metal — every CB6 lane is blocked behind it",
        "no DCENT_OS H616 build exists: Phase 2 (Buildroot aarch64 "
        "rootfs) and Phase 3 (the K-series driver — KF1978 chip id "
        "0x1978 fails closed today, 56 models) precede any installable "
        "payload",
        "the CHIPSENIMA/IMAGEWTY writer round-trip proof does not exist "
        "yet (Phase 1 of the firmware ladder)",
        "the witnessed capstone (live install + witnessed boot + "
        "witnessed rollback) must precede any promotion beyond lab",
    ]
    if capsule_state != "capsule_ready":
        blockers.append(
            f"first-install capsule state is {capsule_state}: publish a "
            f"capsule satisfying the typed contract "
            f"(DCENT_FIRSTINSTALL_CB6_Whatsminer_<version>.tar.gz) and pass "
            f"`dcent whatsminer-first-install inspect` first"
        )
    else:
        capsule_sources = (
            capsule_report.accepted_source_dialects if capsule_report else ()
        )
        if source not in capsule_sources:
            blockers.append(
                "capsule does not accept this source dialect "
                f"({source}); accepted: {', '.join(capsule_sources)}"
            )

    contract_state = (
        "satisfied" if capsule_state == "capsule_ready" else f"blocked ({capsule_state})"
    )
    stages = (
        WhatsminerFirstInstallStage(
            order=1,
            name="Phase-0 UART recon witness",
            state="blocked_until_witnessed",
            plan_command=(
                "projects/dcentos-whatsminer/tools/uart_capture.py "
                "(bench, operator-gated)"
            ),
            gate=(
                "boot log (boot0 prints the PMU identity), the "
                "secure-enable bit, the LUKS master key "
                "(dmsetup table --showkeys), and a rootfs + btminer dump "
                "— the single unblock for every CB6 lane (W-WM4)"
            ),
        ),
        WhatsminerFirstInstallStage(
            order=2,
            name="container-strategy decision",
            state="decision_pending_phase0",
            plan_command="dcent whatsminer-avenues --board cb6-h616",
            gate=(
                "Phase-0-informed fork: Strategy B stock-shaped Gen-2b "
                "container (pure OTA via the extracted LUKS key) vs a "
                "DCENT-owned container (SD CHIPSENIMA/IMAGEWTY); DCENT "
                "encryption must stay customer-rotatable — never inherit "
                "MicroBT's customer-locked eFuse trap"
            ),
        ),
        WhatsminerFirstInstallStage(
            order=3,
            name="capsule contract",
            state=contract_state,
            plan_command=(
                "dcent whatsminer-first-install inspect --capsule "
                "DCENT_FIRSTINSTALL_CB6_Whatsminer_<version>.tar.gz"
            ),
            gate=(
                "operator-Ed25519-signed, versioned first-install capsule "
                "passes the typed contract (the MicroBT/incumbent "
                "industry precedent is not authority)"
            ),
        ),
        WhatsminerFirstInstallStage(
            order=4,
            name="burn-image writer round-trip",
            state="spec_ready_round_trip_pending",
            plan_command="dcent whatsminer-dialect <stock .ima> --json",
            gate=(
                "CHIPSENIMA pack/replace/verify round-trips against the "
                "decoded held stock container (Phase 1, "
                "SD_CARD_BUILD_PLAN.md §12) — or the IMAGEWTY writer, "
                "per the chosen mechanism"
            ),
        ),
        WhatsminerFirstInstallStage(
            order=5,
            name="DCENT_OS H616 build",
            state="pending_firmware_phases",
            plan_command="(firmware project: Phase 2 Buildroot rootfs + Phase 3 K-series driver)",
            gate=(
                "Buildroot aarch64 rootfs (Phase 2) plus the K-series "
                "ASIC driver (Phase 3; KF1978 chip id 0x1978 fails closed "
                "today — the true mining blocker, 56 models)"
            ),
        ),
        WhatsminerFirstInstallStage(
            order=6,
            name="bench SD cold-boot witness",
            state="blocked_until_witnessed",
            plan_command=(
                f"dcent whatsminer-first-install plan --board-target {target} "
                f"--source {source}"
            ),
            gate=(
                "a completed DCENT_OS image must cold-boot on CB6 metal "
                "(witnessed, bench, operator-gated) BEFORE any "
                "persistent-write lane is admitted — the analogue of the "
                "BB SD cold-boot honesty gate (W-WM4)"
            ),
        ),
        WhatsminerFirstInstallStage(
            order=7,
            name="witnessed capstone",
            state="operator_gated_executor_not_built",
            plan_command="(no live executor exists — build only after stages 1-6)",
            gate=(
                "operator-authorized live first install on a bench unit "
                "with witnessed boot health AND witnessed rollback "
                "through the stock SD recovery rail"
            ),
        ),
    )

    return WhatsminerFirstInstallPlan(
        board_target=target,
        source_dialect=source,
        source_label=spec.label,
        dialect_proven=spec.dialect_proven,
        dialect_note=spec.dialect_note,
        access_note=spec.access_note,
        mechanisms=tuple(
            whatsminer_install_mechanism_facts(mechanism)
            for mechanism in sorted(_MECHANISM_SPECS)
        ),
        capsule=capsule_report.to_dict() if capsule_report else None,
        alternatives=_ALTERNATIVE_LANES,
        preflight=_SOURCE_PREFLIGHT[source],
        stages=stages,
        blockers=tuple(blockers),
    )
