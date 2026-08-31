# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Typed contract + offline capsule verifier + staged plan + run-dry apply
gate for the Antminer S19k Pro Amlogic (A113D/AXG, ``am3-aml``) NAND
first-install lane.

Campaign context (2026-08-28 → 2026-08-29): the S19k Pro
(``am3-s19k``) mined its first pool-accepted share under DCENT_OS via
the /tmp Track-1 runtime (2026-08-28), then attempt 10 (2026-08-29)
completed the BOUNDED WORK PROOF on the live unit with BOTH UARTs
credited — required ttyS1+ttyS2, accepted {ttyS1, ttyS2}, v5 FIX-B
dual-credit from one accepted key, nonce 3c8df01a diff 10000, terminal
SafeOff, wrapper exit 0 (transcript cf128c77…/2,291,981 B). Track-1
wrote no NAND byte. The next campaign step is a RELEASED, SIGNED
DCENT_OS image installable through the toolbox. This module types that
rail so the image-builder lane has an exact contract to build against
and the toolbox has an offline inspector, a staged plan, and a
refuse-by-default apply gate — before any real capsule exists.

The geometry truth in :data:`S19K_AML_GEOMETRY` mirrors the canonical
dcentos contract modules (dcentos/dcentrald/dcentrald-common/
src/s19k_am3_install.rs`` + ``s19k_nand_env.rs`` — live `lab unit` NAND/env RE).
Cross-project Python import of Rust sources is not possible, so the mirror
is pinned by a convergence test (``tests/test_s19k_aml_first_install.py``)
that parses the Rust constants and fails on any drift.

The transition mechanism types the already-proven dcentos writer shape
(dcentos/scripts/install_amlogic_persistent.sh): DCENT rootfs
written into the mtd5 ``system`` window (local ``0x05100000`` +
``0x02800000``, 320 eraseblocks of 131072 B), install COMMIT = recovery-flag
eraseblock rewrite to ``0x01``; ROLLBACK RAIL = the stock U-Boot
``recover_to_stock`` bootcmd arm (flag ``0x02`` → ``nandrecovery_env``
import at mtd5-local ``0x04900000`` + ``nand erase.part nvdata``) plus the
full-mtd5 backup in the artifact dir.

Following the am2/BB/Whatsminer lane discipline: this module never imports
a transport, contacts a miner, starts a subprocess, opens a block device,
or authorizes a persistent write. The apply path is RUN-DRY: it re-verifies
the capsule + rollback artifact dir, demands typed operator authority, and
still refuses at the ``CLEAR_FOR_FLASH=false`` boundary the dcentos
contract keeps in force.
"""

from __future__ import annotations

import hashlib
import json
import os
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Mapping, Optional, Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.am2_xil_first_install import (
    _decode_signature,
    _read_capsule_members,
)
from dcent_toolbox.core.install_package import (
    _load_release_pubkey_bytes,
    verify_detached_release_signature,
)

__all__ = [
    "CAPSULE_PACKAGE_TYPE",
    "CAPSULE_SCHEMA",
    "CLEAR_FOR_FLASH",
    "DCENTOS_CONTRACT_RELATIVE",
    "EXPECTED_CAPSULE_NAME",
    "MANIFEST_MEMBER",
    "MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT",
    "NAND_ENV_BACKUP_NAME",
    "NANDRECOVERY_ENV_SIDECAR_NAME",
    "MTD5_BACKUP_NAME",
    "PERSISTENT_IMAGE_VERIFICATION_MEMBER",
    "PERSISTENT_IMAGE_VERIFICATION_SCHEMA",
    "PERSISTENT_IMAGE_SIGNING_ISOLATION_NONCLAIM",
    "CANONICAL_ROOTFS_MEMBER",
    "STAGE1_PROTOCOL_SCHEMA",
    "APPROVED_STAGE1_IMPLEMENTATIONS",
    "STAGE1_AUTHORIZER_MEMBER",
    "STAGE1_AUTHORIZER_SCHEMA",
    "STAGE1_AUTHORIZER_MAX_BYTES",
    "APPROVED_STAGE1_AUTHORIZER_IMPLEMENTATIONS",
    "INSTALL_CUSTODY_SCHEMA",
    "INSTALL_CUSTODY_IMPLEMENTATION_ID",
    "INSTALL_CUSTODY_PROTOCOL",
    "INSTALL_CUSTODY_MODE",
    "INSTALL_CUSTODY_DAEMON_FLAG",
    "INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT",
    "INSTALL_CUSTODY_RESET_CONTRACT",
    "INSTALL_CUSTODY_TRANSCRIPT_SCHEMA",
    "INSTALL_CUSTODY_TERMINAL_RECEIPT_SCHEMA",
    "INSTALL_CUSTODY_SAFEOFF_RECEIPT_SCHEMA",
    "INSTALL_CUSTODY_PENDING_RECEIPT_SCHEMA",
    "INSTALL_CUSTODY_TARGET_REFERENCE_CONFIG_PATH",
    "INSTALL_CUSTODY_STAGED_CONFIG_BASENAME",
    "INSTALL_CUSTODY_MEMBERS",
    "APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS",
    "TARGET_STAGING_BUDGET_SCHEMA",
    "TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES",
    "TARGET_STAGING_WORKING_FREE_RESERVE_BYTES",
    "TARGET_STAGING_ROOTFS_READBACK_MODE",
    "S19K_AML_GEOMETRY",
    "S19K_AML_TARGET",
    "SIGNATURE_MEMBER",
    "SOURCE_BRAIINS_AML_S19K",
    "SOURCE_LUXOS_AML_S19K",
    "SOURCE_LAYOUTS",
    "STAGE1_MEMBER",
    "S19kAmlCapsuleReport",
    "S19kAmlFirstInstallPlan",
    "S19kAmlFirstInstallStage",
    "S19kAmlApplyAuthorization",
    "S19kAmlApplyReport",
    "canonical_s19k_aml_target",
    "canonical_s19k_aml_source",
    "find_workspace_root",
    "s19k_aml_first_install_contract",
    "s19k_aml_geometry_pins",
    "inspect_s19k_aml_capsule",
    "plan_s19k_aml_first_install",
    "apply_confirmation_token",
    "apply_s19k_aml_first_install",
    "s19k_aml_source_facts",
]

CAPSULE_SCHEMA = "dcentos.s19k_aml_first_install.v1"
CAPSULE_PACKAGE_TYPE = "s19k_aml_transition"
EXPECTED_CAPSULE_NAME = "DCENT_FIRSTINSTALL_AM3_S19kPro_<version>.tar.gz"

MANIFEST_MEMBER = "manifest.json"
SIGNATURE_MEMBER = "MANIFEST.sig"
STAGE1_MEMBER = "transition/stage1.sh"
STAGE1_AUTHORIZER_MEMBER = "transition/s19k-stage1-authorizer"
CANONICAL_ROOTFS_MEMBER = "payload/dcent-rootfs.img"
PERSISTENT_IMAGE_VERIFICATION_MEMBER = "evidence/persistent-image-verification.json"
PERSISTENT_IMAGE_VERIFICATION_SCHEMA = "dcentos.s19k-persistent-image-verification/v4"
PERSISTENT_IMAGE_SIGNING_ISOLATION_NONCLAIM = (
    "retained-runtime-metadata-is-not-joined-to-independent-source-"
    "authority-and-exact-oci-boundary"
)
STAGE1_PROTOCOL_SCHEMA = "dcentos.s19k-mtd5-rootfs-window-stage1/v1"
STAGE1_AUTHORIZER_SCHEMA = "dcentos.s19k-stage1-authorizer/v1"
STAGE1_AUTHORIZER_MAX_BYTES = 1024 * 1024
INSTALL_CUSTODY_SCHEMA = "dcentos.s19k-install-custody/v2"
INSTALL_CUSTODY_IMPLEMENTATION_ID = "dcentos-s19k-install-custody-safeoff-v1"
INSTALL_CUSTODY_PROTOCOL = (
    "track1-install-custody-safeoff-terminal-safeoff-stock-restart-pending"
)
INSTALL_CUSTODY_MODE = "install-custody-safeoff"
INSTALL_CUSTODY_DAEMON_FLAG = "--s19k-install-custody-safeoff"
# Exact Rust enum variant which selects the checked GPIO437-only terminal cut.
# The reset-capable Track-1 contract is intentionally a different variant.
INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT = "InstallCustodyGpio437Only"
INSTALL_CUSTODY_RESET_CONTRACT = "not-attempted"
INSTALL_CUSTODY_TRANSCRIPT_SCHEMA = "dcentos.s19k-install-custody-transcript/v1"
INSTALL_CUSTODY_TERMINAL_RECEIPT_SCHEMA = (
    "dcentos.s19k-install-custody-terminal-safeoff/v1"
)
INSTALL_CUSTODY_SAFEOFF_RECEIPT_SCHEMA = "dcentos.s19k-install-custody-safeoff/v1"
INSTALL_CUSTODY_PENDING_RECEIPT_SCHEMA = (
    "dcentos.s19k-install-custody-stock-restart-pending/v1"
)
INSTALL_CUSTODY_TARGET_REFERENCE_CONFIG_PATH = (
    "/usr/share/dcentos/install-custody/dcentrald_s19k.toml"
)
INSTALL_CUSTODY_STAGED_CONFIG_BASENAME = "dcentrald_s19k.toml"
TARGET_STAGING_BUDGET_SCHEMA = "dcentos.s19k-target-staging-budget/v1"
TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES = 512 * 1024
TARGET_STAGING_WORKING_FREE_RESERVE_BYTES = 8 * 1024 * 1024
TARGET_STAGING_ROOTFS_READBACK_MODE = "streaming_sha256_no_rootfs_copy"
INSTALL_CUSTODY_MEMBERS: Mapping[str, str] = {
    "safeoff_dcentrald": "transition/safeoff/dcentrald",
    "safeoff_runner": "transition/safeoff/run_trial",
    "safeoff_custody_observer": "transition/safeoff/supervisor_custody_observer",
    "stock_restart_helper": "transition/safeoff/stock_restart_helper",
    "safeoff_config": "transition/safeoff/dcentrald_s19k.toml",
}

# Production execution requires an independently reviewed stage1 whose exact
# byte identity and audit receipt are pinned here.  The registry is
# deliberately empty until that target-side implementation exists and has
# passed the same geometry/writer review as the canonical dcentos persistent
# installer.  A release signature alone must never promote an arbitrary/no-op
# shell script into NAND authority.
#
# Mapping: implementation_id -> (sha256, bytes, audit_receipt_sha256).
APPROVED_STAGE1_IMPLEMENTATIONS: Mapping[str, tuple[str, int, str]] = {}

# Mapping: authorizer implementation_id -> (sha256, bytes). A target KAT is
# additionally mandatory in the signed manifest. The registry remains empty
# until an ARMv7 binary built from the signed source snapshot passes target KAT.
APPROVED_STAGE1_AUTHORIZER_IMPLEMENTATIONS: Mapping[str, tuple[str, int]] = {}

# Mapping: implementation_id -> the exact five capsule member identities,
# sorted by member path as ``(member, sha256, bytes)``.  This is deliberately
# empty until a fresh ARMv7 owner build, the credential-free config, runner,
# observer, and restart helper have been reviewed and live-proven together.
# A release signature alone must never promote a self-described custody
# bundle into permission to stop stock mining or touch GPIO437.
APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS: Mapping[
    str, tuple[tuple[str, str, int], ...]
] = {}

# Artifact-dir members the dcentos backup path writes (host-streamed
# backups from install_amlogic_persistent.sh + the recoverability sidecar
# contract in s19k_am3_install.rs).
NAND_ENV_BACKUP_NAME = "nand_env.bak"
MTD5_BACKUP_NAME = "mtd5_pre_install.bin"
NANDRECOVERY_ENV_SIDECAR_NAME = "nandrecovery_env.bin"

#: Mirrors ``CLEAR_FOR_FLASH`` in the dcentos ``s19k_am3_install`` contract.
#: While False, no S19k AML execute intent (sysupgrade/restore/rollback)
#: may run. The apply gate below honors the same pin.
CLEAR_FOR_FLASH = False

#: The dcentos contract modules this module's geometry mirrors. The
#: convergence test resolves these relative to the workspace root and
#: fails on any constant drift (skip when the sibling project is absent,
#: e.g. standalone public export).
DCENTOS_CONTRACT_RELATIVE = (
    "dcentos/dcentrald/dcentrald-common/src/s19k_am3_install.rs",
    "dcentos/dcentrald/dcentrald-common/src/s19k_nand_env.rs",
)


# --- the pinned AML/NAND geometry (mirror of the dcentos contract) ---------------


@dataclass(frozen=True)
class S19kAmlGeometry:
    """Every offset the S19k Pro AML first-install rail depends on.

    Values are pinned from the live `lab unit` NAND/env RE and MUST stay in
    exact agreement with the dcentos contract modules (see the module
    docstring and the convergence test). Local offsets are inside physical
    mtd5; global offsets are the raw-chip U-Boot view.
    """

    # Live /proc/mtd: six rows, exact names and sizes.
    proc_mtd_names: tuple[str, ...] = (
        "bootloader",
        "tpl",
        "stock_system",
        "stock_config",
        "overlay",
        "system",
    )
    proc_mtd_sizes: tuple[int, ...] = (
        0x00200000,
        0x00800000,
        0x03200000,
        0x00500000,
        0x02000000,
        0x09900000,
    )
    # Physical mtd5 start on the raw chip (lab unit dmesg: system @0x06700000).
    # NOT the naive size sum 0x06100000 — the 6 MiB hole trap, refused.
    mtd5_base: int = 0x06700000
    mtd5_size_sum_refused: int = 0x06100000
    mtd5_len: int = 0x09900000
    rootfs_mtd: str = "/dev/mtd5"
    rootfs_local_offset: int = 0x05100000
    rootfs_window: int = 0x02800000
    rootfs_erase_count: int = 320
    eraseblock_size: int = 131072
    erase_size: int = 0x20000
    write_size: int = 0x800
    # Recovery-flag eraseblock (global/local) + U-Boot flag semantics.
    recovery_flag_global: int = 0x0B400000
    recovery_flag_local_offset: int = 0x04D00000
    nandrecovery_env_global: int = 0x0B000000
    nandrecovery_env_local_offset: int = 0x04900000
    nandrecovery_env_len: int = 0x10000
    # /dev/nand_env (64 KiB U-Boot env image, CRC32 header).
    nand_env_device: str = "/dev/nand_env"
    nand_env_len: int = 65536
    recovery_flag_installed: int = 0x01
    recovery_flag_first_boot: int = 0x02
    recovery_flag_successful: int = 0x03
    # U-Boot identity + the stock rollback bootcmd arm.
    uboot_version: str = "U-Boot 2015.01"
    bootdelay: int = 1
    console_bootargs: str = "console=ttyS0,115200"
    bootcmd: str = (
        "run try_to_boot_bos_normally; run try_to_boot_bos_after_install; run recover_to_stock"
    )
    uboot_nand_device: int = 1


S19K_AML_GEOMETRY = S19kAmlGeometry()


def s19k_aml_geometry_pins() -> dict:
    """The public geometry pin block (JSON-shaped) the capsule manifest
    must agree with exactly and the convergence test compares against the
    dcentos Rust contract modules."""

    geo = S19K_AML_GEOMETRY
    return {
        "proc_mtd_names": list(geo.proc_mtd_names),
        "proc_mtd_sizes_hex": [f"0x{size:08x}" for size in geo.proc_mtd_sizes],
        "mtd5_base_hex": f"0x{geo.mtd5_base:08x}",
        "mtd5_len_hex": f"0x{geo.mtd5_len:08x}",
        "rootfs_mtd": geo.rootfs_mtd,
        "rootfs_local_offset_hex": f"0x{geo.rootfs_local_offset:08x}",
        "rootfs_window_hex": f"0x{geo.rootfs_window:08x}",
        "rootfs_erase_count": geo.rootfs_erase_count,
        "eraseblock_size": geo.eraseblock_size,
        "recovery_flag_local_offset_hex": f"0x{geo.recovery_flag_local_offset:08x}",
        "nandrecovery_env_local_offset_hex": f"0x{geo.nandrecovery_env_local_offset:08x}",
        "nandrecovery_env_len_hex": f"0x{geo.nandrecovery_env_len:08x}",
        "recovery_flag_values": {
            "installed": geo.recovery_flag_installed,
            "first_boot": geo.recovery_flag_first_boot,
            "successful": geo.recovery_flag_successful,
        },
        "nand_env_device": geo.nand_env_device,
        "nand_env_len": geo.nand_env_len,
    }


# --- board target + source layouts -----------------------------------------------


S19K_AML_TARGET = "am3-s19kpro"

#: Same set as the dcentos ``S19K_LIVE_IDENTITY_ALIASES``.
_TARGET_ALIASES = {
    "am3-s19kpro": "am3-s19kpro",
    "am3-s19k": "am3-s19kpro",
    "am3-aml-s19kpro": "am3-s19kpro",
    "s19kpro": "am3-s19kpro",
}

MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT = "mtd5_rootfs_window_flag_commit"

#: Braiins AML dialect (the lab unit/.88 Track-1 units): root SSH via the
#: Braiins-on-AML adapter, DCENT rootfs target = mtd5 ``system``.
SOURCE_BRAIINS_AML_S19K = "braiins-aml-s19k"
#: LuxOS AML dialect: root SSH, same mtd5 window geometry.
SOURCE_LUXOS_AML_S19K = "luxos-aml-s19k"


@dataclass(frozen=True)
class _SourceSpec:
    label: str
    dialect_note: str
    dialect_proven: bool


_SOURCES: dict[str, _SourceSpec] = {
    SOURCE_BRAIINS_AML_S19K: _SourceSpec(
        label="BraiinsOS AML S19k Pro (the lab unit/.88 Track-1 units)",
        dialect_note=(
            "live-proven on the lab units: the stock 6-row /proc/mtd map, "
            "the mtd5 'system' rootfs window, /dev/nand_env U-Boot 2015.01 "
            "env, and root SSH via the Braiins-on-AML bridge; DCENT_OS "
            "completed the bounded work proof on this dialect via the /tmp "
            "Track-1 runtime (2026-08-29, both UARTs credited: ttyS1+ttyS2) "
            "— precedent, not authority"
        ),
        dialect_proven=True,
    ),
    SOURCE_LUXOS_AML_S19K: _SourceSpec(
        label="LuxOS AML S19k Pro",
        dialect_note=(
            "root-SSH LuxOS dialect on the same 6-row AML NAND geometry; "
            "the dcentos persistent-install script accepts LuxOS targets "
            "(install_amlogic_persistent.sh bridge-firmware requirement)"
        ),
        dialect_proven=True,
    ),
}

SOURCE_LAYOUTS = frozenset(_SOURCES)


def canonical_s19k_aml_target(target: str) -> str:
    key = target.strip().lower()
    if key not in _TARGET_ALIASES:
        raise ValueError(
            f"unknown S19k Pro AML first-install board target: {target!r} "
            f"(known: {S19K_AML_TARGET}, am3-s19k, am3-aml-s19kpro)"
        )
    return _TARGET_ALIASES[key]


def canonical_s19k_aml_source(source: str) -> str:
    key = source.strip().lower()
    if key not in _SOURCES:
        raise ValueError(
            f"unknown S19k Pro AML source layout: {source!r} "
            f"(known: {', '.join(sorted(_SOURCES))}; Bitmain stock is NOT "
            "an accepted source — it is the Track-2 planner evidence gap)"
        )
    return key


def s19k_aml_source_facts(source: str) -> dict:
    key = canonical_s19k_aml_source(source)
    spec = _SOURCES[key]
    return {
        "source_layout": key,
        "label": spec.label,
        "transition_mechanism": MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT,
        "dialect_proven": spec.dialect_proven,
        "dialect_note": spec.dialect_note,
    }


# --- the typed capsule contract --------------------------------------------------


def s19k_aml_first_install_contract() -> dict:
    """The exact contract a DCENT S19k Pro AML first-install capsule must
    satisfy. The firmware/image-builder project builds against it,
    :func:`inspect_s19k_aml_capsule` enforces it, and no S19k AML
    persistent write lane may open before a capsule passes it.
    """

    return {
        "kind": "s19k_aml_first_install_capsule_contract",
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
            f"{MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT}: flash_erase the "
            f"mtd5 'system' rootfs window (local 0x05100000 + 0x02800000, "
            "320 eraseblocks of 131072 B) and nandwrite the DCENT rootfs "
            "image; the install COMMIT is the recovery-flag eraseblock "
            "(local 0x04D00000) rewrite to 0x01; nanddump readback "
            "verifies before the commit. Stock boot chain (mtd0/mtd1) is "
            "never written — the stock U-Boot bootcmd arms "
            "try_to_boot_bos_normally/after_install against the flag byte"
        ),
        "rollback_rail": (
            "recovery flag 0x02 (or any non-0x01/0x03 value) makes the "
            "stock U-Boot run recover_to_stock: env default import from "
            "the backed-up nandrecovery_env blob at mtd5-local "
            "0x04900000 + nand erase.part nvdata. The physical rail is "
            "the full-mtd5 backup (mtd5_pre_install.bin + nand_env.bak + "
            "nandrecovery_env.bin sidecar) in the operator artifact dir"
        ),
        "geometry_authority": (
            "the manifest nand_geometry block must EXACTLY equal the "
            "toolbox geometry pins (s19k_aml_geometry_pins()), which "
            "mirror the canonical dcentos contract modules "
            "s19k_am3_install.rs + s19k_nand_env.rs (live lab unit NAND/env "
            "RE); any disagreement is a capsule_geometry_mismatch refusal"
        ),
        "manifest_fields": {
            "schema": CAPSULE_SCHEMA,
            "package_type": CAPSULE_PACKAGE_TYPE,
            "version": "non-empty version string",
            "board_target": (f"{S19K_AML_TARGET} (aliases am3-s19k, am3-aml-s19kpro)"),
            "accepted_source_layouts": (
                "non-empty list from "
                + ", ".join(sorted(_SOURCES))
                + " (Bitmain stock is never an accepted source: the "
                "root-SSH bridge firmware requirement)"
            ),
            "transition_mechanism": MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT,
            "nand_geometry": (
                "must exactly equal s19k_aml_geometry_pins() — hex values "
                "lowercase, erase counts as integers"
            ),
            "post_install_artifact": (
                "the DCENT_OS S19k artifact the capsule converges to (the "
                "sysupgrade-am3-s19k tar family)"
            ),
            "migration_scope": (
                "declared persistent-state migration (serial/config/pool "
                "state inventory); 'none' must be explicit, never omitted"
            ),
            "artifact_class": (
                "production or test-fixture; only production can enter executor admission"
            ),
            "signing_identity": (
                "exact production-release identity bound to the pinned release public key"
            ),
            "production_image_attestation": (
                f"exact binding to {PERSISTENT_IMAGE_VERIFICATION_MEMBER}, "
                f"{CANONICAL_ROOTFS_MEMBER}, image hash/bytes, and release key"
            ),
            "source_snapshot": (
                "dcentos.s19k-source-snapshot/v1 with signed commit + exact "
                "tree + clean-worktree proof; commit exact-joins the image receipt"
            ),
            "transition_stage1": (
                f"exact {STAGE1_PROTOCOL_SCHEMA} member hash/bytes, reviewed "
                "implementation_id, and audit receipt identity"
            ),
            "transition_stage1_authorizer": (
                f"exact {STAGE1_AUTHORIZER_SCHEMA} member hash/bytes, reviewed "
                "implementation_id, target KAT=true, and source commit exact-join"
            ),
            "install_custody": (
                f"exact {INSTALL_CUSTODY_SCHEMA} {INSTALL_CUSTODY_PROTOCOL} contract "
                "binding the five reviewed SafeOff/custody/stock-restart members; "
                "execution source_layouts is exactly braiins-aml-s19k only and the "
                "target identity profile is initially the exact .80 two-BHB56903 profile"
            ),
            "target_staging_budget": (
                f"exact {TARGET_STAGING_BUDGET_SCHEMA}; counts rootfs, stage1, authorizer, "
                "and all five custody members plus 512 KiB per-unit inputs and an "
                "8 MiB working-free reserve; rootfs readback must stream without a copy"
            ),
            "checksums": "member name → sha256 hex, covering every payload member",
        },
        "required_members": (
            f"manifest.json, MANIFEST.sig, {STAGE1_MEMBER} (the nohup-safe "
            f"on-target transition script), {STAGE1_AUTHORIZER_MEMBER} (the "
            "hash-pinned ARMv7 detached verifier), all five exact "
            "transition/safeoff custody members, "
            f"{PERSISTENT_IMAGE_VERIFICATION_MEMBER}, "
            f"{CANONICAL_ROOTFS_MEMBER}, plus every declared "
            "payload member; only the rootfs image is bounded by the "
            f"0x02800000 NAND window. Total /tmp coexistence is governed by "
            "target_staging_budget and a live df -Pk admission."
        ),
        "naming_convention": EXPECTED_CAPSULE_NAME,
        "anti_forgery": (
            "unsigned, placeholder-key, self-certified, geometry-"
            "mismatched, or contract-mismatched capsules never yield "
            "capsule_ready"
        ),
        "clear_for_flash": (
            f"Toolbox CLEAR_FOR_FLASH={str(CLEAR_FOR_FLASH).lower()} plus an "
            "independently compiled dcentos mutation-contract interlock: even a capsule_ready "
            "capsule + typed operator authority stops at the apply gate "
            "before transport unless both independently reviewed grants flip"
        ),
        "precedent_not_authority": (
            "the 2026-08-29 bounded work proof under DCENT_OS via the /tmp "
            "Track-1 runtime — both UARTs credited (ttyS1+ttyS2, v5 FIX-B "
            "dual-credit, nonce 3c8df01a diff 10000, terminal SafeOff, "
            "wrapper exit 0) — proves the mining stack on this exact SKU; "
            "it is precedent, not write authority; no NAND byte was ever "
            "written by Track-1"
        ),
    }


# --- offline capsule verifier ----------------------------------------------------


@dataclass(frozen=True)
class S19kAmlCapsuleReport:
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
    payload_bytes: int = 0
    signature_state: str = ""
    geometry_state: str = ""
    artifact_class: str = ""
    signing_identity_state: str = ""
    persistent_image_state: str = ""
    persistent_image_verification_id: str = ""
    persistent_image_sha256: str = ""
    persistent_image_bytes: int = 0
    source_snapshot_state: str = ""
    stage1_state: str = ""
    stage1_implementation_id: str = ""
    stage1_authorizer_state: str = ""
    stage1_authorizer_implementation_id: str = ""
    stage1_authorizer_sha256: str = ""
    stage1_authorizer_bytes: int = 0
    stage1_authorizer_target_kat_verified: bool = False
    install_custody_state: str = ""
    install_custody_implementation_id: str = ""
    install_custody_protocol: str = ""
    target_staging_budget_state: str = ""
    target_staging_coexisting_capsule_member_bytes: int = 0
    target_staging_per_unit_inputs_budget_bytes: int = 0
    target_staging_working_free_reserve_bytes: int = 0
    target_staging_required_tmp_free_bytes: int = 0
    rootfs_readback_mode: str = ""
    production_execution_candidate: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    persistent_write_authorized: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _normalize_hex(value: object) -> str:
    text = str(value or "").strip().lower()
    if not text.startswith("0x"):
        text = "0x" + text
    return text


def _geometry_agrees(declared: object) -> tuple[bool, list[str]]:
    """Exact agreement between the manifest nand_geometry block and the
    pinned geometry (the capsule builder must mirror the dcentos contract
    to the byte)."""

    if not isinstance(declared, dict):
        return False, ["manifest nand_geometry is missing or not an object"]
    pins = s19k_aml_geometry_pins()
    problems: list[str] = []
    for key, expected in pins.items():
        actual = declared.get(key)
        if key in ("rootfs_erase_count", "eraseblock_size", "nand_env_len"):
            if not isinstance(actual, int) or isinstance(actual, bool):
                problems.append(f"nand_geometry.{key} must be the integer {expected}")
            elif actual != expected:
                problems.append(f"nand_geometry.{key} != {expected} (got {actual})")
        elif key == "proc_mtd_names":
            if not isinstance(actual, list) or [str(name).strip() for name in actual] != expected:
                problems.append(
                    "nand_geometry.proc_mtd_names != the pinned 6-row /proc/mtd name table"
                )
        elif key == "recovery_flag_values":
            if not isinstance(actual, dict) or actual != expected:
                problems.append(
                    "nand_geometry.recovery_flag_values != "
                    "{installed:1, first_boot:2, successful:3}"
                )
        elif key == "proc_mtd_sizes_hex":
            if (
                not isinstance(actual, list)
                or [_normalize_hex(item) for item in actual] != expected
            ):
                problems.append("nand_geometry.proc_mtd_sizes_hex != the pinned sizes")
        elif key.endswith("_hex"):
            if not isinstance(actual, str) or _normalize_hex(actual) != expected:
                problems.append(f"nand_geometry.{key} != {expected}")
        else:
            # plain-string pins (rootfs_mtd, nand_env_device)
            if actual != expected:
                problems.append(f"nand_geometry.{key} != {expected!r} (got {actual!r})")
    return (not problems), problems


_PERSISTENT_IMAGE_RECEIPT_KEYS = frozenset(
    {
        "schema",
        "phase_id",
        "classification",
        "installable",
        "board",
        "image_sha256",
        "image_bytes",
        "package_sha256",
        "package_bytes",
        "unsigned_package_sha256",
        "unsigned_package_bytes",
        "a_b_unsigned_equality_verified",
        "private_key_excluded_from_builds",
        "isolated_post_ab_signing_verified",
        "post_ab_derivation_and_runtime_metadata_verified",
        "isolated_post_ab_signing_nonclaim",
        "post_ab_signing_id",
        "post_ab_signing_receipt_sha256",
        "host_preflight_id",
        "host_preflight_receipt_sha256",
        "host_preflight_component_sha256",
        "isolated_signer_runtime_id",
        "isolated_signer_runtime_receipt_sha256",
        "isolated_signer_private_key_custody_id",
        "source_commit",
        "source_date_epoch",
        "release_key_sha256",
        "release_key_id",
        "release_manifest_public_key_hex",
        "signed_manifest_sha256",
        "persistent_image_contract_sha256",
        "native_owner_verification_id",
        "native_owner_receipt_sha256",
        "native_owner_artifact_sha256",
        "native_owner_source_files_sha256",
        "native_owner_aarch64_compile_contract_bound",
        "native_owner_source_artifact_build_binding_verified",
        "native_owner_clean_source_commit_bound",
        "stock_recovery_verification_id",
        "stock_recovery_receipt_sha256",
        "stock_recovery_device_id",
        "aml_rootfs_geometry",
        "safeoff_boot_baseline",
        "reproducible_builds_verified",
        "signed_manifest_verified",
        "native_owner_artifact_bound",
        "stock_recovery_receipt_bound",
        "install_authority_granted",
        "mutation_authority_granted",
        "nand_write_authorized",
        "live_hardware_contacted",
        "network_used",
        "verification_id",
    }
)


def _is_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and value == value.lower()
        and all(char in "0123456789abcdef" for char in value)
    )


def _canonical_receipt_bytes(value: Mapping[str, object]) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def _trusted_release_pubkey_hex() -> str:
    return _trusted_release_key_identity()[0]


def _trusted_release_key_identity() -> tuple[str, str, str]:
    """Return raw hex, canonical-SPKI-PEM digest, and SPKI-DER key ID."""

    trusted = _load_release_pubkey_bytes()
    if trusted is None:
        return "", "", ""
    key = Ed25519PublicKey.from_public_bytes(trusted)
    canonical_pem = key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    canonical_der = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return (
        trusted.hex(),
        hashlib.sha256(canonical_pem).hexdigest(),
        hashlib.sha256(canonical_der).hexdigest(),
    )


def _verify_persistent_image_attestation(
    *,
    manifest: Mapping[str, object],
    files: Mapping[str, bytes],
) -> tuple[str, str, str, int, list[str]]:
    """Verify the exact canonical persistent-image v4 receipt.

    The receipt is not a second self-certifying trust anchor: its bytes are a
    declared capsule member, so their SHA-256 is covered by the release-signed
    capsule manifest.  We nevertheless recompute its self-binding
    ``verification_id`` and exact-join it to the rootfs bytes and trusted key.
    """

    problems: list[str] = []
    artifact_class = manifest.get("artifact_class")
    if artifact_class not in {"production", "test-fixture"}:
        problems.append("manifest artifact_class must be production or test-fixture")
        return "invalid", "", "", 0, problems
    if artifact_class == "test-fixture":
        return "test-fixture-no-production-authority", "", "", 0, problems

    raw_attestation = manifest.get("production_image_attestation")
    expected_attestation_keys = {
        "member",
        "verification_id",
        "image_member",
        "image_sha256",
        "image_bytes",
        "release_key_sha256",
        "release_manifest_public_key_hex",
    }
    if not isinstance(raw_attestation, dict) or set(raw_attestation) != expected_attestation_keys:
        problems.append("production_image_attestation must be the exact production binding object")
        return "unverified", "", "", 0, problems
    if raw_attestation.get("member") != PERSISTENT_IMAGE_VERIFICATION_MEMBER:
        problems.append(
            "production_image_attestation.member is not the canonical verification receipt"
        )
    if raw_attestation.get("image_member") != CANONICAL_ROOTFS_MEMBER:
        problems.append(
            "production_image_attestation.image_member is not the canonical rootfs member"
        )

    receipt_bytes = files.get(PERSISTENT_IMAGE_VERIFICATION_MEMBER)
    rootfs = files.get(CANONICAL_ROOTFS_MEMBER)
    if receipt_bytes is None:
        problems.append(f"production capsule is missing {PERSISTENT_IMAGE_VERIFICATION_MEMBER}")
        return "unverified", "", "", 0, problems
    if rootfs is None:
        problems.append(f"production capsule is missing {CANONICAL_ROOTFS_MEMBER}")
        return "unverified", "", "", 0, problems
    try:
        receipt = json.loads(receipt_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        problems.append(f"persistent-image verification receipt is invalid JSON: {exc}")
        return "unverified", "", "", 0, problems
    if not isinstance(receipt, dict) or set(receipt) != _PERSISTENT_IMAGE_RECEIPT_KEYS:
        problems.append("persistent-image verification receipt key set is not exact v4")
        return "unverified", "", "", 0, problems
    if receipt_bytes != _canonical_receipt_bytes(receipt):
        problems.append("persistent-image verification receipt is not canonical JSON")

    verification_id = receipt.get("verification_id")
    unsigned = dict(receipt)
    unsigned.pop("verification_id", None)
    computed_id = hashlib.sha256(_canonical_receipt_bytes(unsigned)).hexdigest()
    if not _is_sha256(verification_id) or verification_id != computed_id:
        problems.append("persistent-image verification_id does not bind the exact receipt")

    image_sha256 = hashlib.sha256(rootfs).hexdigest()
    image_bytes = len(rootfs)
    required_true = (
        "native_owner_aarch64_compile_contract_bound",
        "native_owner_source_artifact_build_binding_verified",
        "native_owner_clean_source_commit_bound",
        "a_b_unsigned_equality_verified",
        "private_key_excluded_from_builds",
        "post_ab_derivation_and_runtime_metadata_verified",
        "reproducible_builds_verified",
        "signed_manifest_verified",
        "native_owner_artifact_bound",
        "stock_recovery_receipt_bound",
    )
    required_false = (
        "install_authority_granted",
        "mutation_authority_granted",
        "nand_write_authorized",
        "live_hardware_contacted",
        "network_used",
    )
    if (
        receipt.get("schema") != PERSISTENT_IMAGE_VERIFICATION_SCHEMA
        or receipt.get("phase_id") != "persistent-image"
        or receipt.get("classification") != "verified"
        or receipt.get("installable") is not True
        or receipt.get("board") != "am3-s19k"
    ):
        problems.append("persistent-image receipt is not exact verified/installable S19k v4")
    for field_name in required_true:
        if receipt.get(field_name) is not True:
            problems.append(f"persistent-image receipt lacks required {field_name}=true")
    for field_name in required_false:
        if receipt.get(field_name) is not False:
            problems.append(f"persistent-image receipt improperly claims {field_name}")
    if receipt.get("isolated_post_ab_signing_verified") is not False:
        problems.append(
            "persistent-image receipt improperly claims isolated post-A/B signing"
        )
    if (
        receipt.get("isolated_post_ab_signing_nonclaim")
        != PERSISTENT_IMAGE_SIGNING_ISOLATION_NONCLAIM
    ):
        problems.append(
            "persistent-image receipt signing-isolation nonclaim is not exact"
        )
    for field_name in (
        "package_sha256",
        "unsigned_package_sha256",
        "release_key_sha256",
        "release_key_id",
        "signed_manifest_sha256",
        "persistent_image_contract_sha256",
        "post_ab_signing_id",
        "post_ab_signing_receipt_sha256",
        "host_preflight_id",
        "host_preflight_receipt_sha256",
        "host_preflight_component_sha256",
        "isolated_signer_runtime_id",
        "isolated_signer_runtime_receipt_sha256",
        "isolated_signer_private_key_custody_id",
        "native_owner_verification_id",
        "native_owner_receipt_sha256",
        "native_owner_artifact_sha256",
        "native_owner_source_files_sha256",
        "stock_recovery_verification_id",
        "stock_recovery_receipt_sha256",
    ):
        if not _is_sha256(receipt.get(field_name)):
            problems.append(f"persistent-image receipt {field_name} is not lowercase SHA-256")
    unsigned_package_bytes = receipt.get("unsigned_package_bytes")
    if (
        not isinstance(unsigned_package_bytes, int)
        or isinstance(unsigned_package_bytes, bool)
        or unsigned_package_bytes <= 0
    ):
        problems.append("persistent-image receipt unsigned_package_bytes is not positive")
    if receipt.get("image_sha256") != image_sha256 or receipt.get("image_bytes") != image_bytes:
        problems.append("persistent-image receipt does not bind the exact capsule rootfs bytes")

    trusted_key_hex, trusted_key_pem_sha256, trusted_key_id = (
        _trusted_release_key_identity()
    )
    if not trusted_key_hex:
        problems.append("trusted D-Central release key is unavailable")
    if receipt.get("release_manifest_public_key_hex") != trusted_key_hex:
        problems.append("persistent-image receipt release key does not match capsule trust")
    if receipt.get("release_key_sha256") != trusted_key_pem_sha256:
        problems.append(
            "persistent-image receipt release_key_sha256 is not the canonical trust-key PEM"
        )
    if receipt.get("release_key_id") != trusted_key_id:
        problems.append(
            "persistent-image receipt release_key_id is not the canonical trust-key DER identity"
        )
    signing_identity = manifest.get("signing_identity")
    if not isinstance(signing_identity, dict) or (
        signing_identity.get("key_id") != receipt.get("release_key_id")
        or signing_identity.get("public_key_hex") != trusted_key_hex
    ):
        problems.append("signing_identity does not exact-join the persistent-image receipt")

    for key, expected in {
        "verification_id": verification_id,
        "image_sha256": image_sha256,
        "image_bytes": image_bytes,
        "release_key_sha256": receipt.get("release_key_sha256"),
        "release_manifest_public_key_hex": trusted_key_hex,
    }.items():
        if raw_attestation.get(key) != expected:
            problems.append(f"production_image_attestation.{key} does not exact-join receipt")

    expected_geometry = {
        "mtd": S19K_AML_GEOMETRY.rootfs_mtd,
        "offset_hex": f"0x{S19K_AML_GEOMETRY.rootfs_local_offset:08x}",
        "offset_bytes": S19K_AML_GEOMETRY.rootfs_local_offset,
        "window_hex": f"0x{S19K_AML_GEOMETRY.rootfs_window:08x}",
        "window_bytes": S19K_AML_GEOMETRY.rootfs_window,
        "erase_size_bytes": S19K_AML_GEOMETRY.erase_size,
        "erase_count": S19K_AML_GEOMETRY.rootfs_erase_count,
    }
    if receipt.get("aml_rootfs_geometry") != expected_geometry:
        problems.append("persistent-image receipt AML rootfs geometry does not match pins")
    baseline = receipt.get("safeoff_boot_baseline")
    if not isinstance(baseline, dict):
        problems.append("persistent-image receipt lacks safeoff_boot_baseline")
    else:
        expected_baseline = {
            "platform": "am3-aml-s19k",
            "board_target": "am3-s19k",
            "rail_gpio": 437,
            "safeoff_value": 1,
            "mining_enabled_at_boot": False,
        }
        for key, expected in expected_baseline.items():
            if baseline.get(key) != expected:
                problems.append(f"safeoff_boot_baseline.{key} is not exact")
        for key in (
            "board_setup_sha256",
            "daemon_init_sha256",
            "mutation_policy_sha256",
            "embedded_release_key_sha256",
            "release_image_marker_sha256",
        ):
            if not _is_sha256(baseline.get(key)):
                problems.append(f"safeoff_boot_baseline.{key} is not SHA-256")

    state = "verified" if not problems else "unverified"
    return state, str(verification_id or ""), image_sha256, image_bytes, problems


def _verify_signing_identity(
    *, manifest: Mapping[str, object], artifact_class: str
) -> tuple[str, list[str]]:
    problems: list[str] = []
    identity = manifest.get("signing_identity")
    if not isinstance(identity, dict) or set(identity) != {
        "profile",
        "key_id",
        "public_key_hex",
    }:
        return "invalid", ["manifest signing_identity key set is not exact"]
    expected_profile = "production-release" if artifact_class == "production" else "test-only"
    if identity.get("profile") != expected_profile:
        problems.append(f"signing_identity.profile must be {expected_profile}")
    if not isinstance(identity.get("key_id"), str) or not identity["key_id"].strip():
        problems.append("signing_identity.key_id is missing")
    trusted = _trusted_release_pubkey_hex()
    if identity.get("public_key_hex") != trusted:
        problems.append("signing_identity.public_key_hex does not match capsule trust")
    return ("verified" if not problems else "invalid"), problems


def _verify_source_snapshot(
    *, manifest: Mapping[str, object], files: Mapping[str, bytes], artifact_class: str
) -> tuple[str, list[str]]:
    snapshot = manifest.get("source_snapshot")
    if artifact_class == "test-fixture":
        if snapshot is not None:
            return "invalid", ["test fixture source_snapshot must be null"]
        return "test-fixture-no-production-authority", []
    expected_keys = {
        "schema",
        "commit",
        "tree",
        "commit_signature_verified",
        "clean_worktree_verified",
    }
    if not isinstance(snapshot, dict) or set(snapshot) != expected_keys:
        return "invalid", ["production source_snapshot key set is not exact"]
    problems: list[str] = []
    if snapshot.get("schema") != "dcentos.s19k-source-snapshot/v1":
        problems.append("source_snapshot schema is not exact")
    for key in ("commit", "tree"):
        value = snapshot.get(key)
        if (
            not isinstance(value, str)
            or len(value) != 40
            or value != value.lower()
            or any(char not in "0123456789abcdef" for char in value)
        ):
            problems.append(f"source_snapshot {key} is not lowercase Git OID")
    for key in ("commit_signature_verified", "clean_worktree_verified"):
        if snapshot.get(key) is not True:
            problems.append(f"source_snapshot lacks {key}=true")
    try:
        persistent = json.loads(files[PERSISTENT_IMAGE_VERIFICATION_MEMBER].decode("ascii"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError):
        persistent = None
    if not isinstance(persistent, dict) or (
        snapshot.get("commit") != persistent.get("source_commit")
    ):
        problems.append("source_snapshot commit does not exact-join image receipt")
    return ("verified" if not problems else "invalid"), problems


def _verify_stage1_identity(
    *, manifest: Mapping[str, object], files: Mapping[str, bytes], artifact_class: str
) -> tuple[str, str, list[str]]:
    problems: list[str] = []
    declaration = manifest.get("transition_stage1")
    expected_keys = {
        "schema",
        "member",
        "sha256",
        "bytes",
        "implementation_id",
        "audit_receipt_sha256",
    }
    if not isinstance(declaration, dict) or set(declaration) != expected_keys:
        return "unapproved", "", ["transition_stage1 key set is not exact"]
    implementation_id = str(declaration.get("implementation_id") or "")
    stage1 = files.get(STAGE1_MEMBER)
    if stage1 is None:
        return "unapproved", implementation_id, [f"{STAGE1_MEMBER} is missing"]
    observed_sha = hashlib.sha256(stage1).hexdigest()
    if declaration.get("schema") != STAGE1_PROTOCOL_SCHEMA:
        problems.append("transition_stage1.schema is not the approved protocol")
    if declaration.get("member") != STAGE1_MEMBER:
        problems.append("transition_stage1.member is not transition/stage1.sh")
    if declaration.get("sha256") != observed_sha or declaration.get("bytes") != len(stage1):
        problems.append("transition_stage1 does not bind the exact script bytes")
    if artifact_class == "test-fixture":
        if implementation_id != "test-fixture-no-production-authority":
            problems.append("test fixture stage1 implementation_id is not explicit")
        if declaration.get("audit_receipt_sha256") not in {None, ""}:
            problems.append("test fixture stage1 must not claim an audit receipt")
        return (
            "test-fixture-no-production-authority" if not problems else "unapproved",
            implementation_id,
            problems,
        )
    approved = APPROVED_STAGE1_IMPLEMENTATIONS.get(implementation_id)
    if approved is None:
        problems.append("transition stage1 implementation is not in the reviewed allowlist")
    else:
        expected_sha, expected_bytes, expected_audit = approved
        if (observed_sha, len(stage1), declaration.get("audit_receipt_sha256")) != (
            expected_sha,
            expected_bytes,
            expected_audit,
        ):
            problems.append("transition stage1 differs from its reviewed allowlist identity")
    return ("approved" if not problems else "unapproved"), implementation_id, problems


def _verify_stage1_authorizer_identity(
    *, manifest: Mapping[str, object], files: Mapping[str, bytes], artifact_class: str
) -> tuple[str, str, str, int, list[str]]:
    """Bind the target detached verifier to member, source, review, and KAT."""

    problems: list[str] = []
    declaration = manifest.get("transition_stage1_authorizer")
    expected_keys = {
        "schema",
        "member",
        "sha256",
        "bytes",
        "implementation_id",
        "target_kat_verified",
        "source_snapshot_commit",
    }
    if not isinstance(declaration, dict) or set(declaration) != expected_keys:
        return "unapproved", "", "", 0, ["transition_stage1_authorizer key set is not exact"]
    implementation_id = str(declaration.get("implementation_id") or "")
    authorizer = files.get(STAGE1_AUTHORIZER_MEMBER)
    if authorizer is None:
        return "unapproved", implementation_id, "", 0, [f"{STAGE1_AUTHORIZER_MEMBER} is missing"]
    observed_sha = hashlib.sha256(authorizer).hexdigest()
    observed_bytes = len(authorizer)
    if not 0 < observed_bytes <= STAGE1_AUTHORIZER_MAX_BYTES:
        problems.append("transition stage1 authorizer size is outside 1 MiB bound")
    if declaration.get("schema") != STAGE1_AUTHORIZER_SCHEMA:
        problems.append("transition_stage1_authorizer.schema is not exact")
    if declaration.get("member") != STAGE1_AUTHORIZER_MEMBER:
        problems.append("transition_stage1_authorizer.member is not canonical")
    if declaration.get("sha256") != observed_sha or declaration.get("bytes") != observed_bytes:
        problems.append("transition_stage1_authorizer does not bind exact member bytes")
    if artifact_class == "test-fixture":
        if implementation_id != "test-fixture-no-production-authority":
            problems.append("test fixture authorizer implementation_id is not explicit")
        if declaration.get("target_kat_verified") is not False:
            problems.append("test fixture authorizer must not claim target KAT")
        if declaration.get("source_snapshot_commit") is not None:
            problems.append("test fixture authorizer must not claim a source commit")
        return (
            "test-fixture-no-production-authority" if not problems else "unapproved",
            implementation_id,
            observed_sha,
            observed_bytes,
            problems,
        )
    source_snapshot = manifest.get("source_snapshot")
    source_commit = source_snapshot.get("commit") if isinstance(source_snapshot, dict) else None
    try:
        persistent = json.loads(files[PERSISTENT_IMAGE_VERIFICATION_MEMBER].decode("ascii"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError):
        persistent = None
    receipt_commit = persistent.get("source_commit") if isinstance(persistent, dict) else None
    if (
        declaration.get("source_snapshot_commit") != source_commit
        or source_commit != receipt_commit
    ):
        problems.append("stage1 authorizer source commit does not exact-join release")
    if declaration.get("target_kat_verified") is not True:
        problems.append("stage1 authorizer lacks target_kat_verified=true")
    approved = APPROVED_STAGE1_AUTHORIZER_IMPLEMENTATIONS.get(implementation_id)
    if approved is None:
        problems.append("stage1 authorizer is not in the reviewed allowlist")
    elif approved != (observed_sha, observed_bytes):
        problems.append("stage1 authorizer differs from its reviewed allowlist identity")
    return (
        "approved" if not problems else "unapproved",
        implementation_id,
        observed_sha,
        observed_bytes,
        problems,
    )


def _member_descriptor(files: Mapping[str, bytes], member: str) -> Optional[dict[str, object]]:
    data = files.get(member)
    if data is None:
        return None
    return {
        "member": member,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }


def _verify_install_custody(
    *,
    manifest: Mapping[str, object],
    files: Mapping[str, bytes],
    artifact_class: str,
) -> tuple[str, str, str, tuple[dict[str, object], ...], list[str]]:
    """Verify the exact release-bound Track-1 custody/restart member set."""

    problems: list[str] = []
    declaration = manifest.get("install_custody")
    expected_keys = {
        "schema",
        "implementation_id",
        "protocol",
        "mode",
        "daemon_flag",
        "physical_safeoff_contract",
        "reset_contract",
        "transcript_schema",
        "terminal_receipt_schema",
        "safeoff_receipt_schema",
        "pending_receipt_schema",
        "target_reference_config_path",
        "staged_config_basename",
        "source_layouts",
        "target_identity_profiles",
        *INSTALL_CUSTODY_MEMBERS,
    }
    if not isinstance(declaration, dict) or set(declaration) != expected_keys:
        return "unverified", "", "", (), ["install_custody key set is not exact"]
    if declaration.get("schema") != INSTALL_CUSTODY_SCHEMA:
        problems.append("install_custody.schema is not exact")
    implementation_id = str(declaration.get("implementation_id") or "")
    if implementation_id != INSTALL_CUSTODY_IMPLEMENTATION_ID:
        problems.append("install_custody.implementation_id is not exact")
    protocol = str(declaration.get("protocol") or "")
    if protocol != INSTALL_CUSTODY_PROTOCOL:
        problems.append("install_custody.protocol is not the reviewed install-custody handoff")
    exact_fields = {
        "mode": INSTALL_CUSTODY_MODE,
        "daemon_flag": INSTALL_CUSTODY_DAEMON_FLAG,
        "physical_safeoff_contract": INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT,
        "reset_contract": INSTALL_CUSTODY_RESET_CONTRACT,
        "transcript_schema": INSTALL_CUSTODY_TRANSCRIPT_SCHEMA,
        "terminal_receipt_schema": INSTALL_CUSTODY_TERMINAL_RECEIPT_SCHEMA,
        "safeoff_receipt_schema": INSTALL_CUSTODY_SAFEOFF_RECEIPT_SCHEMA,
        "pending_receipt_schema": INSTALL_CUSTODY_PENDING_RECEIPT_SCHEMA,
        "target_reference_config_path": INSTALL_CUSTODY_TARGET_REFERENCE_CONFIG_PATH,
        "staged_config_basename": INSTALL_CUSTODY_STAGED_CONFIG_BASENAME,
    }
    for contract_field, expected_value in exact_fields.items():
        if declaration.get(contract_field) != expected_value:
            problems.append(f"install_custody.{contract_field} is not exact")
    if declaration.get("source_layouts") != [SOURCE_BRAIINS_AML_S19K]:
        problems.append("install_custody.source_layouts is not exactly Braiins S19k")
    if declaration.get("target_identity_profiles") != ["live88_two_bhb56903_slots_2_3"]:
        problems.append(
            "install_custody.target_identity_profiles is not the exact .80 unit profile"
        )
    descriptors: list[dict[str, object]] = []
    for role, member in INSTALL_CUSTODY_MEMBERS.items():
        expected = _member_descriptor(files, member)
        actual = declaration.get(role)
        if expected is None:
            problems.append(f"install custody member is missing: {member}")
            continue
        descriptors.append(expected)
        if not isinstance(actual, dict) or set(actual) != {"member", "sha256", "bytes"}:
            problems.append(f"install_custody.{role} descriptor key set is not exact")
        elif actual != expected:
            problems.append(f"install_custody.{role} does not bind exact member bytes")
    descriptors.sort(key=lambda item: str(item["member"]))
    observed_bundle = tuple(
        (str(item["member"]), str(item["sha256"]), int(item["bytes"]))
        for item in descriptors
    )
    if artifact_class == "production":
        approved_bundle = APPROVED_INSTALL_CUSTODY_IMPLEMENTATIONS.get(implementation_id)
        if approved_bundle is None:
            problems.append("install custody bundle is not in the reviewed allowlist")
        elif approved_bundle != observed_bundle:
            problems.append("install custody bundle differs from its reviewed allowlist identity")
    return (
        "verified" if not problems else "unverified",
        implementation_id,
        protocol,
        tuple(descriptors),
        problems,
    )


def _verify_target_staging_budget(
    *,
    manifest: Mapping[str, object],
    files: Mapping[str, bytes],
    custody_descriptors: tuple[dict[str, object], ...],
) -> tuple[str, int, int, int, int, str, list[str]]:
    """Verify the signed /tmp coexistence budget before any live df check."""

    problems: list[str] = []
    declaration = manifest.get("target_staging_budget")
    expected_keys = {
        "schema",
        "rootfs_readback_mode",
        "counted_members",
        "coexisting_capsule_member_bytes",
        "per_unit_inputs_budget_bytes",
        "working_free_reserve_bytes",
        "required_tmp_free_bytes",
    }
    if not isinstance(declaration, dict) or set(declaration) != expected_keys:
        return "unverified", 0, 0, 0, 0, "", ["target_staging_budget key set is not exact"]
    counted: list[dict[str, object]] = []
    for member in (CANONICAL_ROOTFS_MEMBER, STAGE1_MEMBER, STAGE1_AUTHORIZER_MEMBER):
        descriptor = _member_descriptor(files, member)
        if descriptor is not None:
            counted.append(descriptor)
    counted.extend(custody_descriptors)
    counted.sort(key=lambda item: str(item["member"]))
    coexisting = sum(int(item["bytes"]) for item in counted)
    per_unit = TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES
    reserve = TARGET_STAGING_WORKING_FREE_RESERVE_BYTES
    required = coexisting + per_unit + reserve
    mode = str(declaration.get("rootfs_readback_mode") or "")
    if declaration.get("schema") != TARGET_STAGING_BUDGET_SCHEMA:
        problems.append("target_staging_budget.schema is not exact")
    if declaration.get("counted_members") != counted:
        problems.append("target_staging_budget.counted_members does not exact-bind eight members")
    if declaration.get("coexisting_capsule_member_bytes") != coexisting:
        problems.append("target_staging_budget coexisting byte sum is not exact")
    if declaration.get("per_unit_inputs_budget_bytes") != per_unit:
        problems.append("target_staging_budget per-unit input allowance is not exactly 512 KiB")
    if declaration.get("working_free_reserve_bytes") != reserve:
        problems.append("target_staging_budget working-free reserve is not exactly 8 MiB")
    if declaration.get("required_tmp_free_bytes") != required:
        problems.append("target_staging_budget required /tmp free bytes is not the exact sum")
    if mode != TARGET_STAGING_ROOTFS_READBACK_MODE:
        problems.append("target_staging_budget rootfs readback mode is not streaming")
    if len(counted) != 8:
        problems.append("target_staging_budget does not resolve exactly eight members")
    return (
        "verified" if not problems else "unverified",
        coexisting,
        per_unit,
        reserve,
        required,
        mode,
        problems,
    )


def inspect_s19k_aml_capsule(
    capsule_path: Union[str, os.PathLike],
) -> S19kAmlCapsuleReport:
    """Offline verdict for a candidate S19k Pro AML transition capsule.

    Verdicts: ``capsule_ready`` / ``capsule_missing`` / ``capsule_unreadable``
    / ``capsule_manifest_invalid`` / ``capsule_signature_untrusted`` /
    ``capsule_checksum_mismatch`` / ``capsule_geometry_mismatch`` /
    ``capsule_contract_mismatch``.
    """

    path = Path(capsule_path)
    if path.is_symlink() or not path.is_file():
        return S19kAmlCapsuleReport(
            verdict="capsule_missing",
            capsule_path=str(path),
            failures=("capsule file is missing (or not a regular file)",),
        )

    files, sha256, size = _read_capsule_members(path)
    if not files:
        return S19kAmlCapsuleReport(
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
        return S19kAmlCapsuleReport(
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
        return S19kAmlCapsuleReport(
            verdict="capsule_manifest_invalid",
            capsule_path=str(path),
            failures=(f"{MANIFEST_MEMBER} is not valid UTF-8 JSON: {exc}",),
            capsule_sha256=sha256,
            capsule_bytes=size,
            members=tuple(sorted(files)),
        )
    if not isinstance(manifest, dict):
        return S19kAmlCapsuleReport(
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

    geometry_ok, geometry_problems = _geometry_agrees(_field("nand_geometry"))
    geometry_state = (
        "agrees with the pinned dcentos S19k AML geometry"
        if geometry_ok
        else "does not agree with the pinned dcentos S19k AML geometry"
    )
    failures.extend(geometry_problems)

    checksum_failures = False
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
                "checksums declare members absent from the archive: " + ", ".join(sorted(phantom))
            )
    for name in payload_members:
        expected = checksums.get(name)
        if expected is None:
            continue
        actual = hashlib.sha256(files[name]).hexdigest()
        if not isinstance(expected, str) or expected.lower() != actual:
            checksum_failures = True
            failures.append(f"member checksum mismatch: {name}")

    # Required members + payload window bound (the sha256/bytes pin).
    payload_bytes = sum(len(files[name]) for name in payload_members)
    if STAGE1_MEMBER not in files:
        failures.append(f"{STAGE1_MEMBER} is required (the single-mechanism contract)")
    declared_payloads = [m for m in payload_members if m != STAGE1_MEMBER]
    if not declared_payloads:
        failures.append(f"at least one declared payload member is required besides {STAGE1_MEMBER}")
    if CANONICAL_ROOTFS_MEMBER not in files:
        failures.append(f"{CANONICAL_ROOTFS_MEMBER} is required as the exact persistent image")
    rootfs_member_bytes = len(files.get(CANONICAL_ROOTFS_MEMBER, b""))
    if rootfs_member_bytes > S19K_AML_GEOMETRY.rootfs_window:
        failures.append(
            f"rootfs member is {rootfs_member_bytes} bytes, exceeding the "
            f"0x{S19K_AML_GEOMETRY.rootfs_window:x} mtd5 rootfs window"
        )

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
            "manifest migration_scope is missing (an explicit 'none' is required, never omission)"
        )
    canonical_board = ""
    try:
        canonical_board = canonical_s19k_aml_target(board_target)
    except ValueError:
        failures.append(
            f"manifest board_target is not the S19k Pro AML first-install target: {board_target!r}"
        )
    if mechanism != MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT:
        failures.append(
            f"transition_mechanism must be {MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT} "
            f"(got {mechanism!r})"
        )
    if not accepted:
        failures.append("accepted_source_layouts is missing, empty, or not a list of strings")
    else:
        for layout in accepted:
            if layout not in _SOURCES:
                failures.append(f"accepted_source_layouts entry is unknown: {layout!r}")

    # Preserve a distinct structural-contract bucket. Production-image and
    # stage1 approvals are stronger execution-admission layers and must never
    # be collapsed into mere archive validity.
    structural_contract_problem = bool(failures)
    artifact_class = str(_field("artifact_class") or "")
    signing_identity_state, signing_problems = _verify_signing_identity(
        manifest=manifest, artifact_class=artifact_class
    )
    source_snapshot_state, source_snapshot_problems = _verify_source_snapshot(
        manifest=manifest, files=files, artifact_class=artifact_class
    )
    image_state, image_verification_id, image_sha256, image_bytes, image_problems = (
        _verify_persistent_image_attestation(manifest=manifest, files=files)
    )
    stage1_state, stage1_implementation_id, stage1_problems = _verify_stage1_identity(
        manifest=manifest,
        files=files,
        artifact_class=artifact_class,
    )
    (
        stage1_authorizer_state,
        stage1_authorizer_implementation_id,
        stage1_authorizer_sha256,
        stage1_authorizer_bytes,
        stage1_authorizer_problems,
    ) = _verify_stage1_authorizer_identity(
        manifest=manifest,
        files=files,
        artifact_class=artifact_class,
    )
    authorizer_declaration = manifest.get("transition_stage1_authorizer")
    stage1_authorizer_target_kat_verified = bool(
        isinstance(authorizer_declaration, dict)
        and authorizer_declaration.get("target_kat_verified") is True
    )
    (
        install_custody_state,
        install_custody_implementation_id,
        install_custody_protocol,
        custody_descriptors,
        install_custody_problems,
    ) = _verify_install_custody(
        manifest=manifest,
        files=files,
        artifact_class=artifact_class,
    )
    if artifact_class == "production" and accepted != (SOURCE_BRAIINS_AML_S19K,):
        install_custody_problems.append(
            "production accepted_source_layouts must be exactly the audited Braiins custody source"
        )
        install_custody_state = "unverified"
    (
        target_staging_budget_state,
        target_staging_coexisting_bytes,
        target_staging_per_unit_bytes,
        target_staging_reserve_bytes,
        target_staging_required_bytes,
        rootfs_readback_mode,
        target_staging_problems,
    ) = _verify_target_staging_budget(
        manifest=manifest,
        files=files,
        custody_descriptors=custody_descriptors,
    )
    failures.extend(signing_problems)
    failures.extend(source_snapshot_problems)
    failures.extend(image_problems)
    failures.extend(stage1_problems)
    failures.extend(stage1_authorizer_problems)
    failures.extend(install_custody_problems)
    failures.extend(target_staging_problems)

    verdict = "capsule_ready"
    if signature_problem:
        verdict = "capsule_signature_untrusted"
    elif checksum_failures:
        verdict = "capsule_checksum_mismatch"
    elif not geometry_ok:
        verdict = "capsule_geometry_mismatch"
    elif structural_contract_problem:
        verdict = "capsule_contract_mismatch"
    elif artifact_class == "test-fixture":
        verdict = "capsule_test_fixture"
    elif (
        signing_identity_state != "verified"
        or source_snapshot_state != "verified"
        or image_state != "verified"
    ):
        verdict = "capsule_production_image_unverified"
    elif install_custody_state != "verified" or target_staging_budget_state != "verified":
        verdict = "capsule_contract_mismatch"
    elif stage1_state != "approved" or stage1_authorizer_state != "approved":
        verdict = "capsule_stage1_unapproved"
    elif failures:
        verdict = "capsule_contract_mismatch"

    return S19kAmlCapsuleReport(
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
        payload_bytes=payload_bytes,
        signature_state=signature_state,
        geometry_state=geometry_state,
        artifact_class=artifact_class,
        signing_identity_state=signing_identity_state,
        persistent_image_state=image_state,
        persistent_image_verification_id=image_verification_id,
        persistent_image_sha256=image_sha256,
        persistent_image_bytes=image_bytes,
        source_snapshot_state=source_snapshot_state,
        stage1_state=stage1_state,
        stage1_implementation_id=stage1_implementation_id,
        stage1_authorizer_state=stage1_authorizer_state,
        stage1_authorizer_implementation_id=(stage1_authorizer_implementation_id),
        stage1_authorizer_sha256=stage1_authorizer_sha256,
        stage1_authorizer_bytes=stage1_authorizer_bytes,
        stage1_authorizer_target_kat_verified=(stage1_authorizer_target_kat_verified),
        install_custody_state=install_custody_state,
        install_custody_implementation_id=install_custody_implementation_id,
        install_custody_protocol=install_custody_protocol,
        target_staging_budget_state=target_staging_budget_state,
        target_staging_coexisting_capsule_member_bytes=(target_staging_coexisting_bytes),
        target_staging_per_unit_inputs_budget_bytes=(target_staging_per_unit_bytes),
        target_staging_working_free_reserve_bytes=(target_staging_reserve_bytes),
        target_staging_required_tmp_free_bytes=(target_staging_required_bytes),
        rootfs_readback_mode=rootfs_readback_mode,
        production_execution_candidate=verdict == "capsule_ready",
    )


# --- staged first-install plan ---------------------------------------------------


@dataclass(frozen=True)
class S19kAmlFirstInstallStage:
    order: int
    name: str
    state: str
    plan_command: str
    gate: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class S19kAmlFirstInstallPlan:
    kind: str = "s19k_aml_first_install_plan"
    board_target: str = S19K_AML_TARGET
    model: str = "Antminer S19k Pro (Amlogic A113D/AXG, BHB5690x, BM1366 NoPic)"
    source_layout: str = ""
    source_label: str = ""
    transition_mechanism: str = MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT
    geometry: dict = field(default_factory=s19k_aml_geometry_pins)
    expected_capsule: str = EXPECTED_CAPSULE_NAME
    capsule: Optional[dict] = None
    rollback_rail: str = (
        "recovery flag 0x02 → stock U-Boot recover_to_stock (nandrecovery_env "
        "import at mtd5-local 0x04900000 + nand erase.part nvdata); physical "
        "rail = the full-mtd5 backup artifact dir (mtd5_pre_install.bin + "
        "nand_env.bak + nandrecovery_env.bin sidecar)"
    )
    apply_gate: str = (
        "dcent s19k-aml-first-install apply demands typed operator authority "
        "(--authorize-install --acknowledge-rollback-rail "
        "--accept-clear-for-flash --confirmation-token) AND still refuses "
        "with refused_clear_for_flash_false while the dcentos contract keeps "
        "CLEAR_FOR_FLASH=false"
    )
    stages: tuple[S19kAmlFirstInstallStage, ...] = field(default_factory=tuple)
    preflight: tuple[str, ...] = ()
    blockers: tuple[str, ...] = ()
    precedent_note: str = (
        "the 2026-08-29 bounded work proof under DCENT_OS via the /tmp "
        "Track-1 runtime — both UARTs credited (ttyS1+ttyS2, nonce "
        "3c8df01a diff 10000, terminal SafeOff) — proves the mining stack "
        "+ BM1366 ladder on this exact SKU; it wrote no NAND byte and "
        "authorizes none"
    )
    live_executor: str = (
        "implemented_non_authorizing; production blocked before transport by "
        "independent interlocks and unresolved target/witness contracts"
    )
    plan_only: bool = True
    authorizes_execution: bool = False
    persistent_write_authorized: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "plan_only"
    proof_scope: str = "local-s19k-aml-first-install-plan-only"

    def to_dict(self) -> dict:
        return asdict(self)


_PREFLIGHT = (
    "live /proc/mtd must be the exact pinned 6-row table (bootloader, tpl, "
    "stock_system, stock_config, overlay, system) with the pinned sizes — "
    "fail closed on any foreign name, row count, or size",
    "physical mtd5 base must be observed 0x06700000 (dmesg probe); the "
    "naive size-sum base 0x06100000 (the 6 MiB hole) is REFUSED as a "
    "nandwrite base",
    "root shell on the exact unit via the bridge firmware (Braiins AML or "
    "LuxOS with root SSH); Bitmain stock is not an accepted source dialect",
    "mtd5 erasesize must be 131072 and mtd5 name 'system' (live sysfs "
    "admission before any writer runs)",
    "signed on-target stage1 preflight must durably report exact transferred "
    "inputs, identity/geometry, zero bad blocks, stopped stock processes, and "
    "GPIO437 SafeOff=1 before any authority claim or NAND write",
)


def plan_s19k_aml_first_install(
    board_target: str,
    source_layout: str,
    capsule_path: Optional[Union[str, os.PathLike]] = None,
) -> S19kAmlFirstInstallPlan:
    """Offline staged plan for the S19k Pro AML NAND first install.

    Fail-closed: unknown targets/layouts raise (including any Bitmain
    stock source — that is the Track-2 planner evidence gap, not this
    rail); without a verified capsule the plan enumerates exactly what is
    missing and authorizes nothing.
    """

    target = canonical_s19k_aml_target(board_target)
    source = canonical_s19k_aml_source(source_layout)
    spec = _SOURCES[source]

    capsule_report = inspect_s19k_aml_capsule(capsule_path) if capsule_path else None
    capsule_state = capsule_report.verdict if capsule_report else "capsule_not_published"

    blockers: list[str] = [
        "the production-shaped Toolbox executor exists but is explicitly "
        "non-authorizing and not production-ready",
        "no production stage1 implementation is approved and the target-side "
        "stage1 internal CLEAR_FOR_FLASH remains false",
        "the ARMv7 detached stage1 authorizer is not production-approved or "
        "proven by an exact target known-answer test",
        "no audited custody transition currently stops stock mining, proves "
        "GPIO437 SafeOff=1, and restarts stock after a pre-mutation refusal",
        "the Toolbox and independently compiled dcentos mutation contract both "
        "keep CLEAR_FOR_FLASH=false; either one refuses before transport",
        "DCENT_OS has never PERSISTENTLY cold-booted on this SKU (Track-1 "
        "ran from /tmp): the first persistent cold boot is the witnessed "
        "capstone, and no scope-bound authenticated one-time postboot witness "
        "channel exists yet",
        "the rollback rail (recovery flag 0x02 → recover_to_stock + the "
        "full-mtd5 artifact dir) must be captured and restore-proven on "
        "the exact unit before any write",
    ]
    if capsule_state != "capsule_ready":
        blockers.append(
            f"first-install capsule state is {capsule_state}: publish a "
            f"capsule satisfying the typed contract ({EXPECTED_CAPSULE_NAME}) "
            f"and pass `dcent s19k-aml-first-install inspect` first"
        )
    else:
        capsule_sources = capsule_report.accepted_source_layouts if capsule_report else ()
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
        S19kAmlFirstInstallStage(
            order=1,
            name="Track-1 runtime precedent",
            state="satisfied_precedent_not_authority",
            plan_command="dcent install <ip> --plan  (Track-1 runtime record; no NAND write)",
            gate=(
                "the 2026-08-29 bounded work proof under DCENT_OS via the "
                "/tmp Track-1 runtime (both UARTs credited: required "
                "ttyS1+ttyS2, accepted {ttyS1, ttyS2}, v5 FIX-B "
                "dual-credit, nonce 3c8df01a diff 10000, terminal SafeOff, "
                "wrapper exit 0) is the mining-stack witness for this "
                "exact SKU — precedent only, it authorizes no NAND byte"
            ),
        ),
        S19kAmlFirstInstallStage(
            order=2,
            name="capsule contract",
            state=contract_state,
            plan_command=(
                f"dcent s19k-aml-first-install inspect --capsule <{EXPECTED_CAPSULE_NAME}>"
            ),
            gate=(
                "operator-Ed25519-signed, versioned transition capsule "
                "with EXACT geometry agreement passes the typed contract"
            ),
        ),
        S19kAmlFirstInstallStage(
            order=3,
            name="live layout capture",
            state="ready_for_operator",
            plan_command="dcent probe <ip> --deep",
            gate=(
                "exact /proc/mtd 6-row match + observed mtd5 base "
                "0x06700000 on the target unit (size-sum base refused); "
                "read-only preflight pass"
            ),
        ),
        S19kAmlFirstInstallStage(
            order=4,
            name="physical backup capture + dry-run rollback walk",
            state="ready_for_operator",
            plan_command=(
                "dcent s19k-aml-first-install backup <ip> --artifact-dir <new-dir> "
                "--known-hosts <file> --execute-read-only-backup"
            ),
            gate=(
                "full-mtd5 nanddump + nand_env.bak + nandrecovery_env.bin "
                "sidecar + recovery-flag eraseblock + six-MTD logical capture, "
                "duplicate-read checks, and local dry-run recovery/flag walks; "
                "this is a physical backup candidate only. The independently "
                "witnessed stock-recovery rehearsal receipt remains a later "
                "capsule-bound executor-admission gate"
            ),
        ),
        S19kAmlFirstInstallStage(
            order=5,
            name="offline authority preparation",
            state=dry_run_state,
            plan_command=(
                "dcent s19k-aml-first-install apply --capsule <path> "
                "--artifact-dir <dir> --source "
                f"{source} --target <ip> --target-host-key-sha256 <sha256> "
                "--target-identity-sha256 <sha256> "
                "--export-stage1-requests <new-dir>"
            ),
            gate=(
                "exact per-unit pretty JSON requests are exported for detached "
                "offline signing; the Toolbox never loads the release private "
                "key and still makes zero device contact"
            ),
        ),
        S19kAmlFirstInstallStage(
            order=6,
            name="production executor gate",
            state="refused_clear_for_flash_false",
            plan_command=(
                "dcent s19k-aml-first-install apply --capsule <path> "
                "--artifact-dir <dir> --execute --source <bridge-layout> "
                "--target <ip> --known-hosts <file> "
                "--stage1-signature-dir <dir> --authorize-install "
                "--acknowledge-rollback-rail --accept-clear-for-flash "
                "--confirmation-token <token>"
            ),
            gate=(
                "typed one-shot operator authority + capsule_ready + verified "
                "artifact dir + detached signatures + both independent "
                "CLEAR_FOR_FLASH flips; unresolved SafeOff/verifier/postboot "
                "contracts keep production execution unavailable today"
            ),
        ),
    )

    return S19kAmlFirstInstallPlan(
        board_target=target,
        source_layout=source,
        source_label=spec.label,
        capsule=capsule_report.to_dict() if capsule_report else None,
        stages=stages,
        preflight=_PREFLIGHT,
        blockers=tuple(blockers),
    )


# --- run-dry apply gate (K210-executor discipline, zero transport) ----------------


#: The typed one-shot confirmation token an operator must supply. Binds the
#: exact capsule bytes AND the exact rollback material to the authority.
def apply_confirmation_token(
    capsule_sha256: str,
    mtd5_backup_sha256: str,
) -> str:
    return f"S19K-AML-INSTALL:{capsule_sha256}:{mtd5_backup_sha256}"


@dataclass(frozen=True)
class S19kAmlApplyAuthorization:
    """Exact operator authority for one capsule + one rollback artifact dir.

    Mirrors the K210 execution-authorization discipline: every field must
    be explicitly True/exact — the CLI flags are the only constructor path
    an operator has, and a mismatched or partial authorization refuses.
    """

    authorize_install: bool
    acknowledge_rollback_rail: bool
    accept_clear_for_flash: bool
    confirmation_token: str


@dataclass(frozen=True)
class S19kAmlApplyReport:
    state: str
    capsule_path: str = ""
    artifact_dir: str = ""
    failures: tuple[str, ...] = ()
    capsule_verdict: str = ""
    capsule_sha256: str = ""
    backup_admit: Optional[dict] = None
    expected_confirmation_token: str = ""
    planned_execution: tuple[dict, ...] = ()
    clear_for_flash: bool = CLEAR_FOR_FLASH
    executed: bool = False
    authorizes_execution: bool = False
    persistent_write_authorized: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    proof_scope: str = "local-s19k-aml-first-install-run-dry-gate-only"

    def to_dict(self) -> dict:
        return asdict(self)


_PLANNED_EXECUTION = (
    {
        "step": 1,
        "action": "stop mining services cleanly",
        "target": "bosminer/boser (source-dialect services)",
    },
    {
        "step": 2,
        "action": "flash_erase the mtd5 rootfs window",
        "target": "/dev/mtd5 local 0x05100000, 320 eraseblocks of 131072 B",
    },
    {
        "step": 3,
        "action": "nandwrite the DCENT rootfs payload",
        "target": "/dev/mtd5 local 0x05100000 (sha256 readback after)",
    },
    {
        "step": 4,
        "action": "COMMIT: rewrite the recovery-flag eraseblock to 0x01",
        "target": "/dev/mtd5 local 0x04D00000 (128 KiB eraseblock)",
    },
    {
        "step": 5,
        "action": "operator reboot + witnessed persistent cold boot",
        "target": "flag 0x01 → try_to_boot_bos_after_install → boot_bos",
    },
    {
        "step": 6,
        "action": "ROLLBACK RAIL (if aborted): flag 0x02 → recover_to_stock",
        "target": "nandrecovery_env import + nand erase.part nvdata",
    },
)


def _uboot_env_crc_ok(blob: bytes) -> bool:
    """U-Boot env image CRC: u32 LE header vs CRC32 (ISO-HDLC) of body."""

    if len(blob) != S19K_AML_GEOMETRY.nand_env_len:
        return False
    declared = int.from_bytes(blob[:4], "little")
    return (zlib.crc32(blob[4:]) & 0xFFFFFFFF) == declared


def _admit_backup_artifact_dir(artifact_dir: Path) -> tuple[dict, list[str]]:
    """Host-side admission of the rollback artifact dir (names, lengths,
    U-Boot env CRCs, SHA-256 pins). Mirrors the dcentos sidecar contract:
    nandrecovery_env.bin is the recover_env import source; nand_env.bak
    alone is never recoverability-complete."""

    geo = S19K_AML_GEOMETRY
    problems: list[str] = []
    admit: dict = {}

    nand_env_path = artifact_dir / NAND_ENV_BACKUP_NAME
    if nand_env_path.is_symlink() or not nand_env_path.is_file():
        problems.append(f"{NAND_ENV_BACKUP_NAME} is missing (or not a regular file)")
    else:
        blob = nand_env_path.read_bytes()
        if len(blob) != geo.nand_env_len:
            problems.append(
                f"{NAND_ENV_BACKUP_NAME} must be {geo.nand_env_len} bytes (got {len(blob)})"
            )
        elif not _uboot_env_crc_ok(blob):
            problems.append(f"{NAND_ENV_BACKUP_NAME} U-Boot env CRC32 mismatch")
        else:
            admit["nand_env_sha256"] = hashlib.sha256(blob).hexdigest()

    sidecar_path = artifact_dir / NANDRECOVERY_ENV_SIDECAR_NAME
    if sidecar_path.is_symlink() or not sidecar_path.is_file():
        problems.append(
            f"{NANDRECOVERY_ENV_SIDECAR_NAME} sidecar is missing "
            "(recover_env import source; nand_env.bak alone is not "
            "recoverability-complete)"
        )
    else:
        blob = sidecar_path.read_bytes()
        if len(blob) != geo.nandrecovery_env_len:
            problems.append(
                f"{NANDRECOVERY_ENV_SIDECAR_NAME} must be "
                f"{geo.nandrecovery_env_len} bytes (got {len(blob)})"
            )
        elif not _uboot_env_crc_ok(blob):
            problems.append(f"{NANDRECOVERY_ENV_SIDECAR_NAME} U-Boot env CRC32 mismatch")
        else:
            admit["nandrecovery_env_sha256"] = hashlib.sha256(blob).hexdigest()

    mtd5_path = artifact_dir / MTD5_BACKUP_NAME
    if mtd5_path.is_symlink() or not mtd5_path.is_file():
        problems.append(f"{MTD5_BACKUP_NAME} is missing (or not a regular file)")
    else:
        size = mtd5_path.stat().st_size
        if size != geo.mtd5_len:
            problems.append(
                f"{MTD5_BACKUP_NAME} must be the full mtd5 dump of "
                f"0x{geo.mtd5_len:x} bytes (got {size})"
            )
        else:
            digest = hashlib.sha256()
            with mtd5_path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            admit["mtd5_backup_sha256"] = digest.hexdigest()
            flag_local = geo.recovery_flag_local_offset
            handle = mtd5_path.open("rb")
            try:
                handle.seek(flag_local)
                admit["recovery_flag_byte_observed"] = handle.read(1)[0]
            except (OSError, IndexError):
                problems.append("could not read the recovery-flag byte from the backup")
            finally:
                handle.close()

    return admit, problems


def apply_s19k_aml_first_install(
    capsule_path: Union[str, os.PathLike],
    artifact_dir: Union[str, os.PathLike],
    authorization: Optional[S19kAmlApplyAuthorization] = None,
) -> S19kAmlApplyReport:
    """Run-dry apply gate for the S19k Pro AML first install.

    Refusal order (fail-closed, all offline):

    1. no :class:`S19kAmlApplyAuthorization` →
       ``refused_missing_operator_authority`` (the DEFAULT; enumerates the
       exact required flags),
    2. partial flags / mismatched token →
       ``refused_operator_authority_mismatched``,
    3. capsule not ``capsule_ready`` → ``refused_capsule_not_ready``,
    4. artifact dir not recoverability-complete →
       ``refused_backup_artifact_dir``,
    5. token not bound to the exact capsule + mtd5 backup →
       ``refused_operator_authority_mismatched``,
    6. the ``CLEAR_FOR_FLASH=false`` dcentos contract gate →
       ``refused_clear_for_flash_false`` (the terminal run-dry state
       today, even with full authority).

    This function contains no transport, subprocess, socket, or block-
    device code path: it cannot contact the unit. It only ever REFUSES.
    """

    capsule = Path(capsule_path)
    artifacts = Path(artifact_dir)

    if authorization is None:
        return S19kAmlApplyReport(
            state="refused_missing_operator_authority",
            capsule_path=str(capsule),
            artifact_dir=str(artifacts),
            failures=(
                "apply requires explicit operator authority: pass an "
                "S19kAmlApplyAuthorization with authorize_install=True, "
                "acknowledge_rollback_rail=True, accept_clear_for_flash="
                "True, and the exact confirmation_token (CLI: "
                "--authorize-install --acknowledge-rollback-rail "
                "--accept-clear-for-flash --confirmation-token)",
            ),
        )
    if (
        authorization.authorize_install is not True
        or authorization.acknowledge_rollback_rail is not True
        or authorization.accept_clear_for_flash is not True
        or not isinstance(authorization.confirmation_token, str)
        or not authorization.confirmation_token.strip()
    ):
        missing = []
        if authorization.authorize_install is not True:
            missing.append("--authorize-install")
        if authorization.acknowledge_rollback_rail is not True:
            missing.append("--acknowledge-rollback-rail")
        if authorization.accept_clear_for_flash is not True:
            missing.append("--accept-clear-for-flash")
        if not isinstance(authorization.confirmation_token, str) or not (
            authorization.confirmation_token.strip()
        ):
            missing.append("--confirmation-token")
        return S19kAmlApplyReport(
            state="refused_operator_authority_mismatched",
            capsule_path=str(capsule),
            artifact_dir=str(artifacts),
            failures=("operator authority is partial: missing " + ", ".join(missing),),
        )

    report = inspect_s19k_aml_capsule(capsule)
    if report.verdict != "capsule_ready":
        return S19kAmlApplyReport(
            state="refused_capsule_not_ready",
            capsule_path=str(capsule),
            artifact_dir=str(artifacts),
            failures=tuple(report.failures) or (f"capsule verdict is {report.verdict}",),
            capsule_verdict=report.verdict,
            capsule_sha256=report.capsule_sha256,
        )

    admit, problems = _admit_backup_artifact_dir(artifacts)
    if problems:
        return S19kAmlApplyReport(
            state="refused_backup_artifact_dir",
            capsule_path=str(capsule),
            artifact_dir=str(artifacts),
            failures=tuple(problems),
            capsule_verdict=report.verdict,
            capsule_sha256=report.capsule_sha256,
        )

    expected_token = apply_confirmation_token(report.capsule_sha256, admit["mtd5_backup_sha256"])
    if authorization.confirmation_token.strip() != expected_token:
        return S19kAmlApplyReport(
            state="refused_operator_authority_mismatched",
            capsule_path=str(capsule),
            artifact_dir=str(artifacts),
            failures=(
                "confirmation token does not bind this exact capsule + "
                "mtd5 backup (expected "
                f"{expected_token}); one-shot tokens never transfer",
            ),
            capsule_verdict=report.verdict,
            capsule_sha256=report.capsule_sha256,
            backup_admit=admit,
            expected_confirmation_token=expected_token,
        )

    # Full authority + verified inputs — and the dcentos contract still
    # keeps every S19k AML execute intent refused. Run-dry terminal state.
    return S19kAmlApplyReport(
        state="refused_clear_for_flash_false",
        capsule_path=str(capsule),
        artifact_dir=str(artifacts),
        failures=(
            "CLEAR_FOR_FLASH=false in both this gate and the dcentos "
            "s19k_am3_install contract: no S19k AML nandwrite/gpio437/"
            "fw_setenv execute intent may run; flipping it is a dcentos-"
            "side contract decision that may only follow the witnessed "
            "rollback-restore proofs — this gate then hands off to the "
            "separately reviewed live executor lane",
        ),
        capsule_verdict=report.verdict,
        capsule_sha256=report.capsule_sha256,
        backup_admit=admit,
        expected_confirmation_token=expected_token,
        planned_execution=_PLANNED_EXECUTION,
    )


# --- workspace-root discovery (convergence test / dcentos-side consumers) --------


def find_workspace_root() -> Optional[Path]:
    """Locate the monorepo workspace root (contains the toolbox
    and dcentos). None outside the workspace (e.g. standalone
    public export) — callers must treat that as absent, never guess."""

    for candidate in (Path.cwd(), *Path(__file__).resolve().parents):
        if (candidate / "the toolbox").is_dir and (
            candidate / "dcentos"
        ).is_dir():
            return candidate
    return None
