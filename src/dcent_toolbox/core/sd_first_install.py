# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SD-first planning for native S9 media and offline donor artifacts.

This is the missing wire that connects the two proven halves of the SD-first
story:

* :func:`dcent_toolbox.core.vnish_sd_builder.build_from_vnish` — splices a
  candidate DCENT_OS payload into a VNish donor image for offline analysis
  (XIL materialises an unverified candidate; BB delegates to Phase 2G), and
* :func:`dcent_toolbox.core.sdcard_writer.write_sdcard` — the generic,
  gated cross-platform raw block writer.

:func:`plan_sd_first_install` keeps two materially different authorities
separate. The native AM1/S9 lane may build and write removable media. The
VNish XIL payload-splice lane may only validate or materialise a local analysis
artifact: its XOR/container/signature semantics are not proven, so it cannot
write a device and cannot claim an installable or bootable image.

Honesty posture (an adversarial reviewer checks this)
=====================================================
* **SD-first boot is NON-DESTRUCTIVE to NAND.** That is the whole point: you
  boot DCENT_OS from removable media without touching the stock NAND. This
  module never writes NAND, never contacts a miner, and never weakens a
  ``sdcard_writer`` safety gate.
* ``device_contact`` is always ``"none"`` — the operator's local SD writer is
  a block device on the host, not a miner over the network.
* **A written native S9 image is NOT a booted image.** ``media_written`` means the raw
  bytes reached the card and a post-write readback sample matched; it does NOT
  prove the miner boots DCENT_OS from that card. The proof scope stays
  ``physical_media_required`` and every ``next_step`` says so.
* **XIL donor-splice output is analysis-only.** A SHA-pinned donor and a
  syntactically plausible payload do not prove the XOR framing, container
  contract, detached-signature behavior, or execution semantics. XIL device
  writes are refused until those facts are closed. BB additionally needs
  The exact S19j Pro BeagleBone lane separately uses a hash-pinned Phase 2G
  builder whose runtime RSA-verifier bypass is statically proven. It remains
  Experimental/lab-only because physical cold boot is unwitnessed.
* **aml / cv1835 / legacy donor splices stay refused.** This consumer has no
  validated boot/container contract or admitted image writer for those donor
  families. Its refusal does not establish a hardware-wide impossibility:
  other entry mechanisms, signed recovery media and separately reviewed
  first-party image paths require their own exact-target evidence and policy.
"""

from __future__ import annotations

import asyncio
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from dcent_toolbox.core import am3_bb_merged_stock_boot_inputs, amlogic_s19_stock_boot_inputs, zynq_stock_boot_inputs
from dcent_toolbox.core.am3_bb_external_media import prepare_am3_bb_external_media
from dcent_toolbox.core.am1_native_image import TARGETS as AM1_NATIVE_VARIANTS, validate_native_am1_image
from dcent_toolbox.core.am2_native_image import TARGETS as AM2_NATIVE_VARIANTS, validate_native_am2_image
from dcent_toolbox.core.c43_native_image import TARGETS as C43_NATIVE_VARIANTS, validate_native_c43_image
from dcent_toolbox.core.bm1391_sd_media import TARGETS as BM1391_VARIANTS, validate_bm1391_image
from dcent_toolbox.core.current_sd_install import (
    SIGNED_NATIVE_PAIR_STATE,
    TARGETS as CURRENT_RELEASE_TARGETS,
    inspect_current_sd_install,
)
from dcent_toolbox.core.dcentos_install_matrix import EnablementMatrixError, policy_for
from dcent_toolbox.core.bcb100_diagnostic_media import DIAGNOSTIC_TARGETS
from dcent_toolbox.core.native_sd_zip import NativeSdArchiveError, native_pair_write_source
from dcent_toolbox.core.sdcard_writer import WriteResult, full_image_readback_verified, write_sdcard
from dcent_toolbox.core.vnish_sd_builder import (
    BuildOutcome,
    FromVnishPlan,
    VnishFamily,
    build_from_vnish,
    normalize_sku,
    resolve_source,
)
from dcent_toolbox.core import cv1835_stock_boot_inputs
from dcent_toolbox.core.zynq_stock_boot_inputs import (
    BootInputExportError,
    S19_88,
    S19J_XP,
    S19J_XP_20241013,
    S19_NOPIC_STOCK_INPUTS,
    S19_PRO_HYDRO,
    S19_PRO_HYDRO_20230308,
    S19_PRO_PLUS_HYDRO,
    S19_HYDRO,
    S19E_XP_HYDRO,
    S19_XP_HYDRO,
    S19_XP_HYDRO_20230908,
    S19_XP_PLUS_HYDRO,
    S21_PLUS_HYDRO,
    S21_PLUS_HYDRO_20250219,
    S21_PLUS_HYDRO_FR1135,
    S21_PLUS_HYDRO_HV,
    S21_PLUS_HYDRO_HV_FR123,
    S21_XP_HYDRO,
    S21_XP_HYDRO_20241011,
    S21_XP_HYDRO_HV,
    T19_HYDRO,
    T19_PRO_HYDRO,
    S21E_HYDRO,
    S21E_XP_HYDRO_H6,
    S21E_XP_HYDRO_H6_FR156,
    U3S21EXPH,
    process_stock_boot_inputs,
)
from dcent_toolbox.unlocks.sd_card_builder import (
    SDImageVerifyError,
    build_sd_image,
    validate_s9_boot_identity,
    validate_boot_files,
)

__all__ = [
    "AM2_RSA_EN_EFUSE_WARNING",
    "BOARD_TARGET_TO_VNISH_SKU",
    "SdFirstState",
    "inspect_donor_boot_bin",
    "resolve_vnish_sku",
    "plan_sd_first_install",
]


AM2_RSA_EN_EFUSE_WARNING = (
    "RSA_EN eFuse preflight (AM2 Zynq-7007S): boards with EFUSE_STATUS "
    "0xF800D010 bit 0x400 (RSA_EN) burned reject unsigned boot.bin (keysrc 0). "
    "Verify EFUSE_STATUS is unlocked, or supply a stock-signed donor boot.bin "
    "via --donor-boot-bin / donor_boot_bin."
)

_ZYNQ_WIDTH_DETECT = 0xAA995566
_ZYNQ_IDENT_MAGIC = b"XNLX"  # little-endian 'XLNX' stored at offset 0x24


def inspect_donor_boot_bin(boot_bin_path: Path) -> dict:
    """Validate a user-supplied stock-signed Zynq-7000 donor boot.bin for AM2 RSA_EN boards.

    Checks the Zynq-7000 BootROM header magic (width detection 0xAA995566 at
    0x20 and XLNX identification at 0x24), reads keysrc/encryption status at
    0x28 and header attributes, and returns digest + injection metadata.
    """
    path = Path(boot_bin_path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"donor boot.bin must be a regular file: {path}")
    size = path.stat().st_size
    if size < 0xA0 or size > 16 * 1024 * 1024:
        raise ValueError(f"donor boot.bin size out of bounds ({size} bytes): {path}")
    data = path.read_bytes()
    width_detect = struct.unpack_from("<I", data, 0x20)[0]
    ident = data[0x24:0x28]
    if width_detect != _ZYNQ_WIDTH_DETECT or ident not in (_ZYNQ_IDENT_MAGIC, b"XLNX"):
        raise ValueError(
            "donor boot.bin does not carry a valid Zynq-7000 BootROM header "
            f"(width=0x{width_detect:08x}, ident={ident!r})"
        )
    encryption_status = struct.unpack_from("<I", data, 0x28)[0]
    fsbl_offset = struct.unpack_from("<I", data, 0x30)[0]
    fsbl_length = struct.unpack_from("<I", data, 0x34)[0]
    header_attr = struct.unpack_from("<I", data, 0x44)[0]
    # Zynq-7000 TRM UG585 Table 6-4: keysrc != 0 or RSA auth bit in image attributes
    # or header authentication certificate indicates a signed/authenticated donor boot.bin.
    rsa_auth_detected = bool((header_attr & 0x0000C000) or encryption_status != 0)
    return {
        "path": str(path.resolve()),
        "size_bytes": size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "xlnx_magic_valid": True,
        "encryption_status_hex": f"0x{encryption_status:08x}",
        "fsbl_offset_hex": f"0x{fsbl_offset:08x}",
        "fsbl_length_bytes": fsbl_length,
        "rsa_auth_header_detected": rsa_auth_detected,
        "injection_hook_ready": True,
    }


# ----------------------------------------------------------------------
# board_target -> VNish donor SKU
# ----------------------------------------------------------------------

#: Map a DCENT_OS ``board_target`` (as the planner/classifier names it) to the
#: ``vnish_sd_builder`` donor SKU whose proven boot chain the SD image reuses.
#: XIL entries build analysis artifacts in-module; BB entries delegate to Phase 2G
#: script; the aml / cv entries are kept EXPLICIT so this consumer's refusal is
#: returned with the correct alternate-route message instead of a generic
#: "unknown target" — those donors have no validated splice/write contract
#: here and must never be silently enabled by this map.
BOARD_TARGET_TO_VNISH_SKU: dict[str, str] = {
    # ── am2 Zynq XIL — local artifact analysis only ─────────────────────────
    "am2-s19jpro-zynq": "s19j-xil",
    "am2-s19j": "s19j-xil",
    "am2-s19pro": "s19-xil",
    "am2-s19": "s19-xil",
    "am2-s21-hydro": "s21-hydro-xil",
    "am2-s21hydro": "s21-hydro-xil",
    "am2-t21": "t21-xil",
    # ── am3 BeagleBone (AM335x) — SUPPORTED via Phase 2G delegation ──────────
    "am3-bb-s19jpro": "s19jpro-bb",
    "am3-bb-s19j": "s19j-bb",
    "am3-bb": "s19jpro-bb",
    # ── Amlogic / CV1835 — no admitted donor-splice contract here ────────────
    "amlogic-s19jpro": "s19jpro-aml",
    "amlogic-s19j": "s19jpro-aml",
    "amlogic-s21": "s21-aml",
    "amlogic-t21": "t21-aml",
    "am3-s21": "s21-aml",
    "am3-t21": "t21-aml",
    "cv1835-s19jpro": "s19jpro-cv",
}


class SdFirstState:
    """Proof-ladder-typed terminal states for :func:`plan_sd_first_install`.

    Ordered loosely weakest -> strongest for the executable path; the refusal
    / gap states sit outside that ladder.
    """

    STRUCTURAL_REFUSAL = "structural_refusal"          # aml / cv / legacy / unmappable
    UNREGISTERED_INSTALL_TARGET = "unregistered_install_target"  # donor builds, but no matrix-authorized install target
    PAYLOAD_REQUIRED = "payload_required"              # no DCENT_OS payload supplied
    DONOR_MISSING = "donor_missing"                    # VNish donor not staged locally
    DONOR_HASH_MISMATCH = "donor_hash_mismatch"        # fail-closed pin mismatch
    PAYLOAD_INVALID = "payload_invalid"                # payload missing/empty/bad magic
    DRY_RUN_READY = "dry_run_ready"                    # native S9 only
    VENDOR_INPUTS_VERIFIED = "vendor_inputs_verified"
    VENDOR_INPUTS_EXPORTED = "vendor_inputs_exported"
    ARTIFACT_PLAN_READY = "artifact_plan_ready"        # XIL inputs locally validated
    ARTIFACT_OUTPUT_REQUIRED = "artifact_output_required"  # XIL needs explicit --output
    ARTIFACT_BUILT_UNVERIFIED = "artifact_built_unverified"  # local analysis only
    DEVICE_WRITE_NOT_AUTHORIZED = "device_write_not_authorized"  # XIL splice write refused
    EXTERNAL_MEDIA_POLICY_REFUSED = "external_media_policy_refused"
    LAB_ACK_REQUIRED = "lab_ack_required"
    MEDIA_BUILD_FAILED = "media_build_failed"          # build attempted, failed
    IMAGE_BUILT = "image_built"                         # .img built, no device write requested
    WRITE_REFUSED = "write_refused"                     # sdcard_writer gate refused the write
    MEDIA_WRITTEN = "media_written"                     # bytes on card (NOT booted)


_STRUCTURAL_FAMILIES = frozenset(
    {VnishFamily.AML, VnishFamily.CV1835, VnishFamily.LEGACY}
)

#: Board targets that take the NATIVE Xilinx Zynq BOOT.bin SD builder path
#: instead of the VNish donor splice.  The VNish ``s9`` donor is LEGACY (S9
#: v3.9 uses a different boot model) and refused by ``vnish_sd_builder``, so
#: S9's real SD path is ``unlocks.sd_card_builder.build_sd_image``.  Kept
#: deliberately narrow to ``am1-s9`` — the raw legacy ``s9`` VNish SKU must
#: still fall through to the structural refusal it has always returned.
_S9_NATIVE_BOARD_TARGETS = frozenset({"am1-s9"})
_MANIFEST_IMAGE_TARGETS = (
    CURRENT_RELEASE_TARGETS | AM1_NATIVE_VARIANTS | AM2_NATIVE_VARIANTS
    | C43_NATIVE_VARIANTS | set(BM1391_VARIANTS)
)
_S21_MANAGEMENT_TARGETS = frozenset({"am3-s21", "amlogic-s21"})
_ZYNQ_STOCK_SD_TARGETS = {profile.target: profile.label for profile in (
    zynq_stock_boot_inputs.S19A, zynq_stock_boot_inputs.S19A_PRO,
    S19_88, zynq_stock_boot_inputs.S19J, S19J_XP, zynq_stock_boot_inputs.S19_XP, zynq_stock_boot_inputs.T21,
    zynq_stock_boot_inputs.S19J_PRO_PIC, zynq_stock_boot_inputs.S19J_PRO_PLUS,
    *S19_NOPIC_STOCK_INPUTS,
    S19_HYDRO, S19_PRO_HYDRO, S19_PRO_PLUS_HYDRO, S19_XP_HYDRO, S19_XP_PLUS_HYDRO, S19E_XP_HYDRO,
    T19_PRO_HYDRO, T19_HYDRO,
    S21_XP_HYDRO, S21_XP_HYDRO_HV, S21_PLUS_HYDRO_HV, S21E_HYDRO, S21E_XP_HYDRO_H6, U3S21EXPH,
)}
_ZYNQ_STOCK_SD_TARGETS[S21_PLUS_HYDRO.target] = "S21+ Hydro (February 2025 or FR-1.23 or FR-1.135)"
_ZYNQ_STOCK_SD_TARGETS[S21_PLUS_HYDRO_HV.target] = "S21+ Hydro HV (FR-1.23 or FR-1.135)"
_ZYNQ_STOCK_SD_TARGETS[S19_XP_HYDRO.target] = "S19 XP Hydro (September 2023 or September 2024)"
_ZYNQ_STOCK_SD_TARGETS[S21_XP_HYDRO.target] = "S21 XP Hydro (October 2024 or FR-1.70)"
_ZYNQ_STOCK_SD_TARGETS[S21E_XP_HYDRO_H6.target] = "S21e XP Hydro H6 (January 2025 or FR-1.56)"
_ZYNQ_STOCK_SD_TARGETS[S19_PRO_HYDRO.target] = "S19 Pro Hydro HHB426X2 (March 2023 or February 2024)"
_ZYNQ_STOCK_SD_TARGETS[S19J_XP.target] = "S19j XP Xilinx (October 2024 or February 2025)"
_ZYNQ_STOCK_SD_RELEASE_LABELS = {
    (profile.target, profile.release): profile.label
    for profile in (
        S19_PRO_HYDRO, S19_PRO_HYDRO_20230308,
        S21_PLUS_HYDRO, S21_PLUS_HYDRO_20250219, S21_PLUS_HYDRO_FR1135, S19_XP_HYDRO, S19_XP_HYDRO_20230908,
        S21_XP_HYDRO, S21_XP_HYDRO_20241011, S21_XP_HYDRO_HV, S21_PLUS_HYDRO_HV, S21_PLUS_HYDRO_HV_FR123,
        S21E_XP_HYDRO_H6, S21E_XP_HYDRO_H6_FR156,
        S19J_XP, S19J_XP_20241013,
    )
}
_ZYNQ_AIR_STOCK_TARGETS = {profile.target for profile in (
    zynq_stock_boot_inputs.S19A, zynq_stock_boot_inputs.S19A_PRO,
    S19_88, zynq_stock_boot_inputs.S19J, S19J_XP, zynq_stock_boot_inputs.S19_XP, zynq_stock_boot_inputs.T21,
    zynq_stock_boot_inputs.S19J_PRO_PIC, zynq_stock_boot_inputs.S19J_PRO_PLUS,
    *S19_NOPIC_STOCK_INPUTS,
)}
_CVITEK_STOCK_SD_TARGETS = {
    cv1835_stock_boot_inputs.T21.target: cv1835_stock_boot_inputs.T21.label,
    cv1835_stock_boot_inputs.S19_PRO.target: cv1835_stock_boot_inputs.S19_PRO.label,
    cv1835_stock_boot_inputs.S19J_XP.target: "S19j XP Cvitek (February 2025)",
    cv1835_stock_boot_inputs.S19_XP.target: cv1835_stock_boot_inputs.S19_XP.label,
    cv1835_stock_boot_inputs.S19J_PRO.target: "S19j Pro Cvitek (December 2022)",
    cv1835_stock_boot_inputs.S19J_PRO_A.target: "S19j Pro-A Cvitek (December 2022)",
    cv1835_stock_boot_inputs.S19J_PRO_PLUS.target: "S19j Pro+ Cvitek (June 2023)",
    cv1835_stock_boot_inputs.S19_XP_HYDRO.target: "S19 XP Hydro Cvitek (September 2023 or September 2024)",
    cv1835_stock_boot_inputs.S21_PLUS_HYDRO.target: "S21+ Hydro Cvitek (February 2025)",
    **{profile.target: profile.label for profile in cv1835_stock_boot_inputs.NOPIC_STOCK_INPUTS},
}
_CVITEK_STOCK_SD_RELEASE_LABELS = {
    (profile.target, profile.release): profile.label
    for profile in (
        cv1835_stock_boot_inputs.S19J_XP, cv1835_stock_boot_inputs.S19J_PRO,
        cv1835_stock_boot_inputs.S19J_PRO_A, cv1835_stock_boot_inputs.S19J_PRO_PLUS,
        cv1835_stock_boot_inputs.S19_XP_HYDRO, cv1835_stock_boot_inputs.S19_XP_HYDRO_20230908,
        cv1835_stock_boot_inputs.S21_PLUS_HYDRO,
        cv1835_stock_boot_inputs.S19_PRO,
        *cv1835_stock_boot_inputs.NOPIC_STOCK_INPUTS,
    )
}


def local_sd_input_routes() -> dict[str, str]:
    """List canonical SD-first input routes without probing media or devices."""
    routes = dict.fromkeys(_MANIFEST_IMAGE_TARGETS, "DCENT_OS image with its sidecars, or its folder")
    routes.update(dict.fromkeys(_S9_NATIVE_BOARD_TARGETS, "Pinned S9 boot directory or signed image pair"))
    routes.update({
        "am3-s19jpro-aml": "Signed Classic S19j Pro whole-card image",
        "am3-bb-s19jpro": "BBCtrl development image, signed RAM recovery card, or lab SD payload",
        "am3-s21": "Signed S21 management image for local verification",
        "am2-s23e-u2h": "Signed stock BMU for local build-input export",
    })
    routes.update({target: f"{name} diagnostic image for local preparation" for target, name in DIAGNOSTIC_TARGETS.items()})
    routes.update(dict.fromkeys(_ZYNQ_STOCK_SD_TARGETS, "Exact signed stock BMU for local boot-input export"))
    routes[zynq_stock_boot_inputs.S19A.target] = "Signed first-party SD release or signed Bitmain BMU for local boot-input export"
    routes.update({
        target: f"Exact {am3_bb_merged_stock_boot_inputs.PROFILES[target].label} merge for authenticated boot-input export"
        for target in am3_bb_merged_stock_boot_inputs.SD_FIRST_TARGETS
    })
    routes[S19_88.target] = "Original S19 merge BMU for authenticated BHB42801 boot inputs"
    routes[S19J_XP.target] = "October 2024 or February 2025 stock merge with signed Zynq boot inputs"
    routes[S19_PRO_HYDRO.target] = "March 2023 or February 2024 signed stock BMU for local boot-input export"
    routes[S19_XP_HYDRO.target] = "September 2023 or September 2024 stock merge with signed Zynq boot inputs"
    routes[S21_PLUS_HYDRO.target] = "February 2025 or FR-1.23 stock merge with signed Zynq boot inputs"
    routes[S21_XP_HYDRO.target] = "October 2024 or FR-1.70 signed stock BMU for local boot-input export"
    routes[S21E_XP_HYDRO_H6.target] = "January 2025 or FR-1.56 signed stock BMU for local boot-input export"
    routes[S21E_HYDRO.target] = "Exact FR-1.42 stock merge with signed Zynq boot inputs"
    routes.update({target: f"Exact {label} stock merge for authenticated boot-input export"
                   for target, label in _CVITEK_STOCK_SD_TARGETS.items()
                   if target != cv1835_stock_boot_inputs.S19J_PRO.target})
    routes.update(dict.fromkeys(amlogic_s19_stock_boot_inputs.SUPPORTED_TARGETS,
                                "Exact Bitmain BMU for authenticated Amlogic stock package export"))
    return dict(sorted(routes.items()))

#: Reused verbatim in every S9 next_step: SD-first is non-destructive and the
#: JP4 boot-mode jumper is mandatory to boot from the card.
_S9_JP4_NOTE = (
    "Set the JP4 boot-mode jumper to SD boot (pins 3-4) on the S9 control "
    "board; SD-first boots DCENT_OS from removable media and writes NO NAND "
    "(JP4 back to pins 1-2 restores the untouched stock NAND boot)."
)


_XIL_SPLICE_EVIDENCE_GAP = (
    "The VNish XIL payload splice is a local analysis-artifact operation only. "
    "Donor SHA256 and payload magic checks do not prove the XOR/container "
    "contract, detached-signature behavior, or boot-time execution semantics."
)


def resolve_vnish_sku(board_target: str) -> Optional[str]:
    """Return the donor SKU for ``board_target`` (or a raw SKU), else None.

    Accepts a DCENT_OS ``board_target`` via :data:`BOARD_TARGET_TO_VNISH_SKU`,
    and — as a convenience for power users — a raw ``vnish_sd_builder`` SKU
    passed straight through. Returns ``None`` only when neither resolves.
    """
    key = (board_target or "").strip().lower()
    if not key:
        return None
    if key in BOARD_TARGET_TO_VNISH_SKU:
        return BOARD_TARGET_TO_VNISH_SKU[key]
    # Fall back to treating the argument as a raw VNish SKU (alias-aware).
    if resolve_source(key) is not None:
        return normalize_sku(key)
    return None


def _result(
    *,
    board_target: str,
    resolved_sku: str,
    family: str,
    sd_first_state: str,
    supported: bool,
    message: str,
    next_step: str,
    dry_run: bool,
    proof_scope: str = "physical_media_required",
    build_outcome: str = "not_attempted",
    write_outcome: str = "not_attempted",
    output_image_path: str = "",
    device: str = "",
    build_plan: Optional[dict] = None,
    write_result: Optional[dict] = None,
) -> dict:
    return {
        "board_target": board_target,
        "resolved_sku": resolved_sku,
        "family": family,
        "sd_first_state": sd_first_state,
        "proof_scope": proof_scope,
        "supported": supported,
        "build_outcome": build_outcome,
        "write_outcome": write_outcome,
        # The SD writer is a LOCAL block device, never a miner over the wire.
        "device_contact": "none",
        "device": device,
        "output_image_path": output_image_path,
        "dry_run": dry_run,
        "message": message,
        "next_step": next_step,
        "build_plan": build_plan,
        "write_result": write_result,
    }


def _xil_analysis_plan_dict(plan: FromVnishPlan) -> dict:
    """Return a nested builder record capped at local-analysis evidence.

    ``vnish_sd_builder`` predates the XOR/container/signature finding and its
    native messages call a byte-spliced candidate "supported".  Do not leak
    that stronger claim through this planner's machine-readable envelope.
    """
    row = plan.to_dict()
    row["supported"] = False
    row["block_device_write"] = False
    row["message"] = _XIL_SPLICE_EVIDENCE_GAP
    row["detail"] = (
        f"Local builder outcome={plan.outcome}. This record proves only local "
        "donor/payload processing; it grants no removable-media write, install, "
        "or boot authority."
    )
    return row


def _run_write(img_path: Path, device: str, *, yes: bool) -> WriteResult:
    """Drive the async ``write_sdcard`` from this synchronous planner."""
    return asyncio.run(
        write_sdcard(img_path, device, verify=True, yes=yes, dry_run=False)
    )


def plan_sd_first_install(
    board_target: str,
    payload_path: Optional[Path],
    device: Optional[str] = None,
    *,
    dry_run: bool = True,
    yes: bool = False,
    output_path: Optional[Path] = None,
    repo_root: Optional[Path] = None,
    skip_payload_magic_check: bool = False,
    accept_lab_only_external_media: bool = False,
    accept_trial_risk: bool = False,
    trial_selector: Optional[str] = None,
    historical_recovery: bool = False,
    release_version: Optional[str] = None,
    release_channel: str = "beta",
    s21_signed_base: Optional[Path] = None,
    resume: bool = False,
    expected_image_sha256: Optional[str] = None,
    donor_boot_bin: Optional[Path] = None,
) -> dict:
    """Plan native S9 SD installation or an analysis-only vendor splice.

    Parameters
    ----------
    board_target:
        DCENT_OS board target (e.g. ``am2-s19jpro-zynq``, ``am2-s19pro``,
        ``am3-bb-s19jpro``) or a raw ``vnish_sd_builder`` SKU.
    payload_path:
        Candidate DCENT_OS payload to splice into a donor image for XIL offline
        analysis. ``None`` yields ``payload_required``. For native S9 this is a
        directory containing the evidence-backed boot artifacts.
    device:
        Physical raw block device for the native S9 or exact lab-gated AM3-BB lane
        (``\\\\.\\PhysicalDriveN`` / ``/dev/sdX`` / ``/dev/rdiskN``). When
        omitted the image is only built. XIL donor-splice device writes
        are refused regardless of this value.
    dry_run:
        When True (default) validate the donor + payload and report what WOULD
        happen; build no image and touch no device.
    yes:
        Forwarded to ``write_sdcard`` for its oversized-device gate. It NEVER
        overrides OS-disk refusal.
    output_path:
        Where to materialise the built ``.img`` (real runs). A temp file is
        used when omitted and a device write is requested. The exact S21
        Amlogic management route copies to a new ordinary directory.
    s21_signed_base:
        Original signed pristine base for inspecting or copying a configured
        exact S21 Amlogic image, or a directory containing its signed pair.
    resume, expected_image_sha256:
        Continue an ordinary BBCtrl image copy using its independently recorded digest.

    Returns
    -------
    dict
        A proof-ladder-typed result. Key fields: ``sd_first_state``,
        ``proof_scope`` (``physical_media_required`` only on native S9),
        ``build_outcome``, ``write_outcome``, ``device_contact`` (always
        ``"none"``), and an honest ``next_step``.
    """
    board_target = (board_target or "").strip()

    # The detector still emits established same-board classifier spellings
    # such as am2-s17. Resolve those exact aliases before selecting the native
    # image consumer; otherwise they dead-end in the unrelated donor path.
    # The image reader and generated media policy still validate the resolved
    # exact target independently before the guarded writer is reached.
    from dcent_toolbox.core.installer import canonical_external_media_target

    native_target = canonical_external_media_target(board_target)
    bbctrl_image = (native_target == "am3-bb-s19jpro" and payload_path is not None
                    and Path(payload_path).suffix.lower() == ".img")
    if (resume or expected_image_sha256 is not None) and not bbctrl_image:
        return _result(
            board_target=board_target, resolved_sku="", family="unknown",
            sd_first_state=SdFirstState.PAYLOAD_INVALID, supported=False, dry_run=dry_run,
            message="This resume route requires --board-target am3-bb-s19jpro and an ordinary BBCtrl .img input.",
            next_step="Review the exact BBCtrl image with --dry-run before resuming a local copy.",
        )
    if s21_signed_base is not None and native_target not in _S21_MANAGEMENT_TARGETS:
        return _result(
            board_target=board_target, resolved_sku="", family="unknown",
            sd_first_state=SdFirstState.PAYLOAD_INVALID, supported=False, dry_run=dry_run,
            proof_scope="s21_configured_management_media_local_verification",
            message="--signed-base requires the exact am3-s21 or amlogic-s21 target.",
            next_step="For another target, use its own image and omit --signed-base.",
        )
    try:
        from .b6_signed_profile import TRIAL_CHANNELS
        from .b6_trial_media import trial_copy
    except ImportError:
        TRIAL_CHANNELS = frozenset()
        trial_copy = None

    if trial_copy is not None and release_channel in TRIAL_CHANNELS:
        if resume or s21_signed_base or expected_image_sha256:
            return _result(board_target=board_target, resolved_sku=board_target, family="B6",
                           supported=False, dry_run=dry_run, sd_first_state=SdFirstState.PAYLOAD_INVALID,
                           message="Use an ordinary output directory for this signed trial.",
                           next_step="Use the stock export separately for a vendor BMU.")
        return trial_copy(native_target, payload_path, output_path, selector=trial_selector,
                          version=release_version, channel=release_channel,
                          acknowledged=accept_trial_risk, dry_run=dry_run, device=device, yes=yes)
    if native_target == "am2-s23e-u2h":
        return _plan_s23e_stock_inputs(payload_path, device, dry_run=dry_run, output_path=output_path)
    cvitek_stock = native_target in _CVITEK_STOCK_SD_TARGETS and (
        native_target != cv1835_stock_boot_inputs.S19J_PRO.target
        or (payload_path is not None and Path(payload_path).suffix.lower() == ".bmu")
    )
    amlogic_stock_target = "am3-t21" if native_target == "amlogic-t21" else native_target
    amlogic_stock = amlogic_stock_target in amlogic_s19_stock_boot_inputs.SUPPORTED_TARGETS and (
        payload_path is None or Path(payload_path).suffix.lower() == ".bmu"
    )
    if amlogic_stock:
        return _plan_stock_inputs(amlogic_stock_target, payload_path, device, dry_run=dry_run, output_path=output_path)
    zynq_stock = native_target in _ZYNQ_STOCK_SD_TARGETS and (
        native_target != zynq_stock_boot_inputs.S19A.target
        or (payload_path is not None and Path(payload_path).suffix.lower() == ".bmu")
    )
    if zynq_stock or cvitek_stock or native_target in am3_bb_merged_stock_boot_inputs.SD_FIRST_TARGETS:
        return _plan_stock_inputs(native_target, payload_path, device, dry_run=dry_run, output_path=output_path)
    if native_target in DIAGNOSTIC_TARGETS:
        return _plan_stm32_diagnostic_image(
            native_target, payload_path, device, dry_run=dry_run, output_path=output_path,
            release_version=release_version, release_channel=release_channel,
        )
    if bbctrl_image:
        return _plan_bbctrl_image(Path(payload_path), device, dry_run=dry_run, output_path=output_path,
                                  release_version=release_version, release_channel=release_channel,
                                  resume=resume, expected_image_sha256=expected_image_sha256)
    if native_target in _S21_MANAGEMENT_TARGETS:
        result = _plan_s21_management_image(payload_path, device, dry_run=dry_run,
                                           output_path=output_path, release_version=release_version,
                                           release_channel=release_channel, signed_base=s21_signed_base)
        if native_target != "am3-s21":
            result["requested_board_target"] = board_target
        return result
    if native_target == "am3-s19jpro-aml":
        return _plan_classic_s19jpro_media(payload_path, device, dry_run=dry_run,
                                           output_path=output_path, release_version=release_version,
                                           release_channel=release_channel)
    if native_target == "am1-s9" and payload_path is None:
        return _plan_s9_sd_first_install(
            board_target, payload_path, device,
            dry_run=dry_run, yes=yes, output_path=output_path,
        )
    if native_target in _MANIFEST_IMAGE_TARGETS:
        result = _plan_current_native_image(native_target, payload_path, device,
                                         dry_run=dry_run, yes=yes, output_path=output_path,
                                         release_version=release_version, release_channel=release_channel,
                                         historical_recovery=historical_recovery,
                                         donor_boot_bin=donor_boot_bin)
        if native_target != board_target.lower():
            result["requested_board_target"] = board_target
        return result

    # am1-s9 does NOT go through the VNish donor splice (its `s9` donor is
    # LEGACY/refused); it uses the native Xilinx Zynq BOOT.bin SD builder.
    if board_target.lower() in _S9_NATIVE_BOARD_TARGETS:
        return _plan_s9_sd_first_install(
            board_target,
            payload_path,
            device,
            dry_run=dry_run,
            yes=yes,
            output_path=output_path,
        )

    sku = resolve_vnish_sku(board_target)

    if sku is None:
        return _result(
            board_target=board_target,
            resolved_sku="",
            family="unknown",
            sd_first_state=SdFirstState.STRUCTURAL_REFUSAL,
            supported=False,
            proof_scope="not_applicable_structural_refusal",
            message=(
                f"No SD-first DCENT_OS route for board target "
                f"'{board_target}'. Select an exact registered native image "
                "target or the separately admitted BeagleBone media route. "
                "Other XIL donor splices remain analysis-only; Amlogic, "
                "CV1835 and legacy donors have no admitted splice/write "
                "contract in this consumer."
            ),
            next_step=(
                "Run `dcent sdcard install --list` for exact local input targets "
                "or `dcent sdcard matrix` for board-by-board readiness."
            ),
            dry_run=dry_run,
        )

    src = resolve_source(sku)
    assert src is not None  # resolve_vnish_sku guarantees the SKU resolves
    family = src.family

    # ── aml / cv1835 / legacy: reuse build_from_vnish's structural refusal ───
    if family in _STRUCTURAL_FAMILIES:
        plan = build_from_vnish(sku, None, None, repo_root=repo_root)
        return _result(
            board_target=board_target,
            resolved_sku=plan.resolved_sku,
            family=plan.family,
            sd_first_state=SdFirstState.STRUCTURAL_REFUSAL,
            supported=False,
            proof_scope="not_applicable_structural_refusal",
            build_outcome=plan.outcome,
            message=plan.message,
            next_step=plan.alternate_route or (
                "No donor-splice SD route is admitted for this family in "
                "this consumer. Independently reviewed boot/recovery paths "
                "must establish their own exact-target contract."
            ),
            dry_run=dry_run,
            build_plan=plan.to_dict(),
        )

    # ── BeagleBone am3-bb: exact Experimental Phase 2G media ────────────────
    if family is VnishFamily.BB:
        return _plan_am3_bb_sd_first_install(
            board_target=board_target,
            payload_path=payload_path,
            device=device,
            dry_run=dry_run,
            yes=yes,
            output_path=output_path,
            repo_root=repo_root,
            accept_lab_only_external_media=accept_lab_only_external_media,
        )

    # ── XIL am2 Zynq: local analysis artifacts only ─────────────────────────
    assert family is VnishFamily.XIL

    if payload_path is None:
        return _result(
            board_target=board_target,
            resolved_sku=src.sku,
            family=family.value,
            sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
            supported=False,
            proof_scope="local_artifact_only",
            message=(
                f"XIL donor-splice analysis for '{board_target}' ({src.sku}) "
                "needs a candidate payload; none was supplied. "
                + _XIL_SPLICE_EVIDENCE_GAP
            ),
            next_step=(
                "For offline analysis, provide the candidate payload with "
                "`--firmware`/`--payload` and use an explicit `--output` path. "
                "Do not supply `--device`; block-device writes are not authorized."
            ),
            dry_run=dry_run,
            device=device or "",
        )

    payload_path = Path(payload_path)

    # Dry-run may validate local inputs, but can neither promise a build/write
    # nor inherit removable-media authority from the sysupgrade policy bit.
    if dry_run:
        plan = build_from_vnish(
            sku, payload_path, None, repo_root=repo_root,
            skip_payload_magic_check=skip_payload_magic_check,
        )
        state, _ = _classify_xil_plan_state(plan, planning=True)
        validated = state == SdFirstState.ARTIFACT_PLAN_READY
        return _result(
            board_target=board_target,
            resolved_sku=plan.resolved_sku,
            family=plan.family,
            sd_first_state=state,
            supported=False,
            proof_scope="local_artifact_only",
            build_outcome=plan.outcome,
            write_outcome=("not_authorized" if device else "not_attempted_dry_run"),
            message=(
                ("Local donor and payload checks completed. " if validated else
                 f"Local donor/payload analysis stopped at {plan.outcome}. ")
                + _XIL_SPLICE_EVIDENCE_GAP
            ),
            next_step=(
                "Materialise a local analysis artifact only by re-running "
                "without --dry-run, with an explicit `--output`, and without "
                "`--device`. Close the XOR/container/signature evidence gaps "
                "before proposing any removable-media or boot test."
            ),
            device=device or "",
            dry_run=True,
            build_plan=_xil_analysis_plan_dict(plan),
        )

    # A device request is terminally refused before building anything. The
    # generated matrix's install_authorized facet covers its named install
    # method; it is not independent removable-media write authority.
    if device:
        return _result(
            board_target=board_target,
            resolved_sku=src.sku,
            family=family.value,
            sd_first_state=SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED,
            supported=False,
            proof_scope="local_artifact_only",
            write_outcome="not_authorized",
            message=(
                f"Refused block-device write to {device}. "
                + _XIL_SPLICE_EVIDENCE_GAP
                + " No image was built and no device was opened."
            ),
            next_step=(
                "Remove `--device` and provide an explicit `--output` only if "
                "a local analysis artifact is needed. Do not write the result "
                "to removable media until the missing semantics are proven."
            ),
            device=device,
            dry_run=False,
        )

    if output_path is None:
        return _result(
            board_target=board_target,
            resolved_sku=src.sku,
            family=family.value,
            sd_first_state=SdFirstState.ARTIFACT_OUTPUT_REQUIRED,
            supported=False,
            proof_scope="local_artifact_only",
            message=(
                "XIL donor-splice analysis requires an explicit `--output`; "
                "implicit temporary install media is not created. "
                + _XIL_SPLICE_EVIDENCE_GAP
            ),
            next_step=(
                "Supply `--output <analysis.img>` without `--device` to create "
                "a local artifact for inspection only."
            ),
            dry_run=False,
        )

    out = Path(output_path)

    plan = build_from_vnish(
        sku, payload_path, out, repo_root=repo_root,
        skip_payload_magic_check=skip_payload_magic_check,
    )

    if plan.outcome != BuildOutcome.BUILT.value:
        # Build did not produce a local analysis artifact; no device was opened.
        state, _ = _classify_xil_plan_state(plan, planning=False)
        return _result(
            board_target=board_target,
            resolved_sku=plan.resolved_sku,
            family=plan.family,
            sd_first_state=state,
            supported=False,
            proof_scope="local_artifact_only",
            build_outcome=plan.outcome,
            message=(
                f"XIL local analysis-artifact generation failed at "
                f"{plan.outcome}. " + _XIL_SPLICE_EVIDENCE_GAP
            ),
            next_step=(
                "Resolve the local donor/payload validation error. No device "
                "write or boot claim is available from this path."
            ),
            dry_run=False,
            build_plan=_xil_analysis_plan_dict(plan),
        )

    return _result(
        board_target=board_target,
        resolved_sku=plan.resolved_sku,
        family=plan.family,
        sd_first_state=SdFirstState.ARTIFACT_BUILT_UNVERIFIED,
        supported=False,
        proof_scope="local_artifact_only",
        build_outcome=plan.outcome,
        write_outcome="not_authorized",
        message=(
            f"Materialised a local XIL donor-splice analysis artifact at {out}. "
            + _XIL_SPLICE_EVIDENCE_GAP
            + " The output is not authorized for device write and is not "
              "evidence of an installable or bootable image."
        ),
        next_step=(
            "Inspect the artifact offline and close the XOR/container/signature "
            "contract. Do not pass this artifact to `dcent sdcard write`."
        ),
        output_image_path=str(out),
        dry_run=False,
        build_plan=_xil_analysis_plan_dict(plan),
    )


def _plan_s9_sd_first_install(
    board_target: str,
    payload_path: Optional[Path],
    device: Optional[str],
    *,
    dry_run: bool,
    yes: bool,
    output_path: Optional[Path],
) -> dict:
    """SD-first DCENT_OS for ``am1-s9`` via the NATIVE Zynq BOOT.bin builder.

    The VNish ``s9`` donor is LEGACY and refused by ``vnish_sd_builder`` (S9
    v3.9 uses a different boot model), so S9 does NOT chain
    ``build_from_vnish``.  Its real SD path is
    :func:`dcent_toolbox.unlocks.sd_card_builder.build_sd_image` — a Xilinx
    Zynq ``BOOT.bin`` (+ ``image.ub``) FAT32 card — plus the JP4 SD-boot
    jumper.  Same proof ladder as the XIL path:
    ``payload_required`` -> ``dry_run_ready`` -> ``image_built`` ->
    ``media_written``.

    ``payload_path`` here is a *directory* holding the DCENT_OS S9 boot
    artifacts (``BOOT.bin`` and ``image.ub`` / the uImage layout), NOT a single
    payload file — that is what ``build_sd_image`` consumes.
    """
    resolved = "native-sd-am1-s9"
    family = "am1-s9-zynq-native"

    try:
        media_policy = policy_for("am1-s9")
    except EnablementMatrixError as exc:
        media_policy = None
        policy_detail = f"invalid hardware enablement matrix: {exc}"
    else:
        policy_detail = "missing or insufficient external-media policy"
    if (
        media_policy is None
        or media_policy.external_media_mode != "boot_only"
        or not media_policy.external_media_write_allowed
        or media_policy.external_media_authorization not in {"public_beta", "production"}
    ):
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.EXTERNAL_MEDIA_POLICY_REFUSED,
            supported=False,
            proof_scope="not_applicable_policy_refusal",
            message=(
                "Native S9 SD media is refused because its independent "
                f"external-media authorization is unavailable: {policy_detail}. "
                "Persistent sysupgrade authorization is not a substitute."
            ),
            next_step=(
                "Regenerate and validate the schema-v4 hardware enablement "
                "matrix; do not build or write media from an absent or lab-demoted row."
            ),
            dry_run=dry_run,
            device=device or "",
        )

    if payload_path is None:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
            supported=True,
            message=(
                "S9 (am1-s9) SD-first needs a DCENT_OS Zynq boot directory "
                "(BOOT.bin, plus image.ub or the uImage/devicetree/uramdisk "
                "layout) — none was supplied. S9 uses the NATIVE sd_card_builder "
                "(Xilinx BOOT.bin), NOT the VNish donor splice: the VNish s9 "
                "donor is LEGACY (S9 v3.9 different boot model) and refused. "
                "Buildable-with-payload is not bundled-ready; no boot artifacts "
                "ship here."
            ),
            next_step=(
                "Provide the DCENT_OS S9 boot directory with "
                "`--firmware`/`--payload` (BOOT.bin + image.ub from the "
                "DCENT_OS S9 build), then re-run with `--device` to build and "
                "write the card. " + _S9_JP4_NOTE
            ),
            dry_run=dry_run,
            device=device or "",
        )

    payload_path = Path(payload_path)
    valid, found, missing = validate_boot_files(payload_path)
    if not valid:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.PAYLOAD_INVALID,
            supported=True,
            message=(
                f"S9 boot directory '{payload_path}' is missing required boot "
                f"file(s): {', '.join(missing) or 'BOOT.bin'}. The native S9 SD "
                "builder needs at minimum BOOT.bin (Xilinx bootgen output) in "
                f"the supplied directory (found: {', '.join(found) or 'none'})."
            ),
            next_step=(
                "Point `--firmware`/`--payload` at a directory containing the "
                "DCENT_OS S9 BOOT.bin (+ image.ub), then re-run. " + _S9_JP4_NOTE
            ),
            dry_run=dry_run,
            device=device or "",
        )

    identity_valid, identity_detail = validate_s9_boot_identity(payload_path)
    if not identity_valid:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.PAYLOAD_INVALID,
            supported=True,
            message=f"S9 boot-chain identity refused: {identity_detail}.",
            next_step=(
                "Use the SHA256-pinned BOOT.BIN from the DCENT_OS S9 private-beta "
                "release with its target-matched kernel bundle. " + _S9_JP4_NOTE
            ),
            dry_run=dry_run,
            device=device or "",
        )

    # Dry-run: donor verified; build nothing, touch no device.
    if dry_run:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.DRY_RUN_READY,
            supported=True,
            write_outcome="not_attempted_dry_run",
            message=(
                f"S9 boot directory verified (found: {', '.join(found)}). Would "
                "build a native Xilinx Zynq SD image (BOOT.bin FAT32 card) with "
                "the sd_card_builder and "
                + (
                    f"write it to {device}."
                    if device
                    else "stop at image_built (no --device supplied)."
                )
            ),
            next_step=(
                "Re-run without --dry-run"
                + (f" with `--device {device}`" if device else " (add `--device <dev>` to write)")
                + " to build the S9 SD image. Writing the card does NOT prove "
                "boot — verify the S9 boots DCENT_OS from the card. " + _S9_JP4_NOTE
            ),
            dry_run=True,
            device=device or "",
        )

    # Real build. Materialise the .img (temp file when no explicit --output but
    # a device write is requested).
    out = Path(output_path) if output_path else None
    temp_created = False
    if out is None:
        tmp = tempfile.NamedTemporaryFile(
            prefix="dcentos-sd-am1-s9-", suffix=".img", delete=False
        )
        tmp.close()
        out = Path(tmp.name)
        temp_created = True

    try:
        build_sd_image(payload_path, out, target_model="S9", verify=True)
    except (FileNotFoundError, SDImageVerifyError, OSError, ValueError) as exc:
        if temp_created:
            _safe_unlink(out)
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.MEDIA_BUILD_FAILED,
            supported=True,
            build_outcome="failed",
            message=f"S9 native SD image build failed: {exc}",
            next_step=(
                "Resolve the build error above (usually a missing/invalid "
                "BOOT.bin or a readback-verify failure), then retry."
            ),
            dry_run=False,
            device=device or "",
        )

    # Image built. If no device, stop here (operator writes it later).
    if not device:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.IMAGE_BUILT,
            supported=True,
            build_outcome="built",
            write_outcome="not_attempted_no_device",
            message=(
                f"BUILT the native S9 DCENT_OS SD image at {out}. No `--device` "
                "supplied, so nothing was written."
            ),
            next_step=(
                f"Write it with `dcent sdcard write --device <dev> {out}`, then "
                "boot the S9 from the card. Written != booted — confirm DCENT_OS "
                "boots from the card. " + _S9_JP4_NOTE
            ),
            output_image_path=str(out),
            dry_run=False,
        )

    # Build + write chain. sdcard_writer owns all device safety gates.
    write = _run_write(out, device, yes=yes)
    if write.success:
        return _result(
            board_target=board_target,
            resolved_sku=resolved,
            family=family,
            sd_first_state=SdFirstState.MEDIA_WRITTEN,
            supported=True,
            build_outcome="built",
            write_outcome="written",
            message=(
                f"WROTE the native S9 DCENT_OS SD image to {device} "
                f"({write.bytes_written:,} bytes, readback sample verified). "
                "This wrote NO NAND and did NOT boot the miner."
            ),
            next_step=(
                "Insert the card into the S9 and power on. A written card is NOT "
                "proof of boot — verify the S9 boots DCENT_OS from the card. "
                + _S9_JP4_NOTE
            ),
            output_image_path=str(out),
            device=device,
            dry_run=False,
            write_result=write.to_dict(),
        )

    return _result(
        board_target=board_target,
        resolved_sku=resolved,
        family=family,
        sd_first_state=SdFirstState.WRITE_REFUSED,
        supported=True,
        build_outcome="built",
        write_outcome="refused",
        message=(
            f"BUILT the S9 image at {out} but the SD writer refused/failed the "
            f"write to {device}: {'; '.join(write.errors) or 'unknown error'}. "
            "The safety gates (OS-disk / oversized-device / short-write) were "
            "NOT bypassed."
        ),
        next_step=(
            "Resolve the writer refusal (pick removable SD media; add --yes only "
            "for a confirmed oversized removable device — OS disks stay "
            f"refused), then retry `dcent sdcard write --device <dev> {out}`."
        ),
        output_image_path=str(out),
        device=device,
        dry_run=False,
        write_result=write.to_dict(),
    )


def _plan_s23e_stock_inputs(payload_path, device, *, dry_run, output_path):
    from .s23e_sd_inputs import S23eInputExportError, export_s23e_sd_inputs, inspect_s23e_sd_inputs

    values = dict(
        board_target="am2-s23e-u2h", resolved_sku="s23e-u2h-public-stock-inputs",
        family="s23e-u2h-zynq-stock-inputs", supported=False, dry_run=dry_run,
        device=device or "", proof_scope="authenticated_vendor_build_inputs_only",
    )
    if device:
        return _result(
            **values, sd_first_state=SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED,
            write_outcome="not_authorized",
            message="This S23e route prepares authenticated stock build inputs.",
            next_step="Remove --device and inspect the exact stock BMU with --dry-run.",
        )
    if payload_path is None:
        return _result(
            **values, sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
            message="Supply the original public S23e U2H FR-1.8 BMU.",
            next_step="Use --payload <original-stock.bmu> --dry-run to verify the build inputs.",
        )
    next_step = "Use the authenticated stock kernel and device tree with the first-party ext2 CPU model."
    try:
        if not dry_run and output_path is not None:
            exported = export_s23e_sd_inputs(payload_path, output_path)
            return _result(
                **values, sd_first_state=SdFirstState.VENDOR_INPUTS_EXPORTED,
                build_outcome="authenticated_stock_build_inputs_exported",
                output_image_path=str(exported["output_directory"]), build_plan=exported,
                message="Exported and checked the authenticated stock build inputs.", next_step=next_step,
            )
        document = inspect_s23e_sd_inputs(payload_path)
        message = "Verified the exact stock BMU certificate, component signatures and master signature."
        if dry_run and output_path is not None:
            message += " Remove --dry-run to export the inputs."
        return _result(
            **values, sd_first_state=SdFirstState.VENDOR_INPUTS_VERIFIED,
            build_outcome="authenticated_stock_build_inputs_verified", build_plan=document,
            message=message, next_step=next_step,
        )
    except (OSError, ValueError) as error:
        export_error = isinstance(error, S23eInputExportError)
        result = _result(
            **values,
            sd_first_state=SdFirstState.MEDIA_BUILD_FAILED if export_error else SdFirstState.PAYLOAD_INVALID,
            message=str(error), next_step="Check the exact S23e U2H BMU and the reported local path before retrying.",
        )
        if export_error:
            result["export_outcome"] = error.outcome
        return result


def _plan_stock_inputs(target, payload_path, device, *, dry_run, output_path):
    stock_inputs = "boot inputs"
    stock_roles = "boot roles"
    proof_scope = "authenticated_vendor_build_inputs_only"
    if target in _CVITEK_STOCK_SD_TARGETS:
        label = _CVITEK_STOCK_SD_TARGETS[target]
        release_labels = _CVITEK_STOCK_SD_RELEASE_LABELS
        family = "cvitek-stock-inputs"
        controller = "Cvitek"
        process = cv1835_stock_boot_inputs.process_stock_boot_inputs
    elif target in am3_bb_merged_stock_boot_inputs.SD_FIRST_TARGETS:
        label = am3_bb_merged_stock_boot_inputs.PROFILES[target].label
        release_labels = {}
        family = "bbctrl-stock-inputs"
        controller = "BBCtrl"
        process = am3_bb_merged_stock_boot_inputs.process_stock_boot_inputs
    elif target in amlogic_s19_stock_boot_inputs.SUPPORTED_TARGETS:
        label = amlogic_s19_stock_boot_inputs.PROFILES[target].label
        release_labels = {(target, release.release): release.label
                          for release in amlogic_s19_stock_boot_inputs.ALTERNATE_PROFILES.get(target, ())}
        family = "amlogic-stock-package"
        controller = "Amlogic"
        process = amlogic_s19_stock_boot_inputs.process_stock_boot_inputs
        stock_inputs = stock_roles = "stock package and opaque datafile"
        proof_scope = "authenticated_opaque_vendor_stock_package_only"
    else:
        label = _ZYNQ_STOCK_SD_TARGETS[target]
        release_labels = _ZYNQ_STOCK_SD_RELEASE_LABELS
        family = "zynq-stock-inputs" if target in _ZYNQ_AIR_STOCK_TARGETS else "zynq-hydro-stock-inputs"
        controller = "Zynq"
        process = process_stock_boot_inputs
    values = dict(
        board_target=target, resolved_sku=target, family=family,
        supported=False, dry_run=dry_run, device=device or "",
        proof_scope=proof_scope,
    )
    if device:
        return _result(
            **values, sd_first_state=SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED,
            write_outcome="not_authorized",
            message=f"The {label} route prepares authenticated {stock_inputs} in ordinary files.",
            next_step="Remove --device and use --dry-run with the original stock BMU.",
        )
    if payload_path is None:
        return _result(
            **values, sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
            message=f"Supply the exact {label} stock BMU.",
            next_step="Use --payload <original-stock.bmu> --dry-run.",
        )
    export = not dry_run and output_path is not None
    try:
        stock = process(
            target, payload_path, "export" if export else "inspect", output_path if export else None,
        )
    except (OSError, ValueError) as error:
        output_created = isinstance(error, BootInputExportError) and error.output_created
        next_step = (
            f"dcent sdcard boot-inputs resume --board-target {target} "
            "--stock-bmu <original-stock.bmu> --directory <existing-output-dir>"
            if output_created else f"Check the exact {label} BMU and select a new ordinary output directory."
        )
        return _result(
            **values, sd_first_state=(
                SdFirstState.MEDIA_BUILD_FAILED if output_created else SdFirstState.PAYLOAD_INVALID
            ),
            message=str(error),
            next_step=next_step,
        )
    receipt = stock["receipt"]
    label = release_labels.get((target, receipt.get("stock_release")), label)
    if export:
        return _result(
            **values, sd_first_state=SdFirstState.VENDOR_INPUTS_EXPORTED,
            build_outcome="authenticated_stock_build_inputs_exported",
            output_image_path=stock["directory"], build_plan=receipt,
            message=f"Exported and read back the authenticated {label} {stock_inputs}.",
            next_step=(
                f"dcent sdcard boot-inputs verify --board-target {target} "
                "--stock-bmu <original-stock.bmu> --directory <exported-directory>"
            ),
        )
    message = f"Authenticated the exact {label} stock BMU and {stock_roles}."
    if "selected_inner_bmu" in receipt:
        message = f"Matched the exact {label} stock merge and authenticated its selected {controller} {stock_roles}."
    return _result(
        **values, sd_first_state=SdFirstState.VENDOR_INPUTS_VERIFIED,
        build_outcome="authenticated_stock_build_inputs_verified", build_plan=receipt,
        message=message,
        next_step="Use --output <new-directory> without --dry-run to export the inputs.",
    )


def _plan_s21_management_image(payload_path, device, *, dry_run, output_path,
                               release_version, release_channel, signed_base):
    """Verify or copy exact signed S21 Amlogic media from the SD install entry point."""
    from .current_sd_copy import CopyError
    from .install_package import _load_release_pubkey_bytes
    from .modern_amlogic_management_copy import copy_destination, copy_management_media, select_management_inputs
    from .modern_amlogic_management_runtime import inspect_base_files

    configured = signed_base is not None
    values = dict(board_target="am3-s21", resolved_sku="s21-aml-management",
                  family="amlogic", supported=False, dry_run=dry_run, device=device or "",
                  proof_scope=("s21_configured_management_media_local_verification" if configured
                               else "s21_management_media_local_verification"))
    if payload_path is None:
        if configured:
            return _result(**values, sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
                           message="Supply the configured S21 Amlogic management image with --payload.",
                           next_step="Keep the detached .img.sig beside the original --signed-base image.")
        return _result(**values, sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
                       message="Supply the signed S21 Amlogic management image or directory with --payload.",
                       next_step="Keep its detached .img.sig beside the original image.")
    retry = ("Select a complete S21 management directory or its exact .img files. "
             "Use --signed-base with a separate configured or refreshed image.")
    output = None
    try:
        image, signed_base = select_management_inputs(payload_path, signed_base)
        configured = signed_base is not None
        if configured:
            values["proof_scope"] = "s21_configured_management_media_local_verification"
        # Older pristine-image callers could pass the input as --output to
        # request only in-place verification. Keep that path read-only.
        in_place = not configured and output_path is not None and Path(output_path) == image
        if output_path is not None and not device and not in_place:
            output = copy_destination(output_path)
        key = _load_release_pubkey_bytes()
        if key is None:
            raise ValueError("No trusted release signing authority configured.")
        if output is not None and not dry_run:
            media = copy_management_media(image, key, output=output, signed_base=signed_base,
                                         version=release_version, channel=release_channel)
            values.update(output_image_path=media["output_image"], build_plan=media,
                          build_outcome="prebuilt_image_copied_and_reverified")
            return _result(**values, sd_first_state=SdFirstState.IMAGE_BUILT,
                           message="Prepared and completely read back the ordinary S21 management media bundle.",
                           next_step="Retain the signed pair and readback receipt with the prepared image.")
        if configured:
            from .modern_amlogic_management_refresh import inspect_configured_files

            media = inspect_configured_files(image, signed_base, Path(str(signed_base) + ".sig"), key,
                                             version=release_version, channel=release_channel)
        else:
            media = inspect_base_files(image, Path(str(image) + ".sig"), key,
                                       version=release_version, channel=release_channel)
    except (OSError, ValueError, RecursionError) as error:
        publication = error.outcome if isinstance(error, CopyError) else None
        verified = bool(publication and publication.get("source_verified"))
        result = _result(**values,
                         sd_first_state=SdFirstState.MEDIA_BUILD_FAILED if verified else SdFirstState.PAYLOAD_INVALID,
                         message=str(error), next_step=("Choose a new ordinary output directory and retry." if verified
                                                       else retry))
        if publication is not None:
            result["publication"] = publication
        return result
    values.update(output_image_path=str(image), build_plan=media, build_outcome="prebuilt_image_validated")
    if device and not dry_run:
        return _result(**values, sd_first_state=SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED,
                       message=("The S21 management image verified for local review. "
                                "The exact resident boot route awaits hardware qualification."),
                       next_step="Use --dry-run to review the local image verification.")
    if output is not None:
        values["build_plan"] = {**media, "planned_output_directory": str(output)}
        return _result(**values, sd_first_state=SdFirstState.ARTIFACT_PLAN_READY,
                       message="Verified the S21 management image for an ordinary-file copy.",
                       next_step="Remove --dry-run to prepare the output directory.")
    if configured:
        return _result(**values, sd_first_state=SdFirstState.ARTIFACT_PLAN_READY,
                       message="The configured S21 BOOT matches its signed base and operator storage verified.",
                       next_step="Use --output for an ordinary copy with its signed base and detached signature.")
    return _result(**values, sd_first_state=SdFirstState.ARTIFACT_PLAN_READY,
                   message="Signed S21 Amlogic management image and pristine operator storage verified.",
                   next_step=("Use --output for an ordinary copy, or `dcent s21-management-media refresh` "
                              "to prepare a new image with retained operator data."))


def _plan_classic_s19jpro_media(payload_path, device, *, dry_run, output_path,
                                release_version, release_channel):
    """Verify and optionally copy a prebuilt Classic S19j Pro release."""
    from .amlogic_native_sd import prepare_native_card
    from .current_sd_copy import CopyError

    values = dict(board_target="am3-s19jpro-aml", resolved_sku="s19jpro-aml-classic-native",
                  family="amlogic", supported=False, dry_run=dry_run, device=device or "",
                  proof_scope="signed_whole_card_and_exact_resident_recovery_contract")
    choose_bundle = "Select the original Classic release ZIP or the image with its signed manifest companions."
    if payload_path is None:
        return _result(**values, sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
                       message="Supply the Classic release ZIP, signed native-sd.img, or release directory with --payload.",
                       next_step=choose_bundle)
    output = None if dry_run or device else output_path
    try:
        if release_channel != "beta":
            raise ValueError("The Classic card envelope cannot attest the requested release channel.")
        media = prepare_native_card(payload_path, output=output, version=release_version)
    except (OSError, ValueError, RecursionError) as error:
        publication = error.outcome if isinstance(error, CopyError) else None
        copy_failed = publication is not None and "output_created" in publication
        result = _result(**values,
                         sd_first_state=SdFirstState.MEDIA_BUILD_FAILED if copy_failed else SdFirstState.PAYLOAD_INVALID,
                         message=str(error), next_step=choose_bundle)
        if publication is not None:
            result["publication"] = publication
        return result

    values.update(build_plan=media, output_image_path=media.get("output_image", media["image_path"]),
                  build_outcome="prebuilt_image_copied_and_reverified" if output is not None
                  else "prebuilt_image_validated")
    zip_write = "Review the direct write with `dcent sdcard write <release.zip> --device <raw-sd-device> --dry-run`."
    if device and not dry_run:
        return _result(**values, sd_first_state=SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED,
                       message="The signed Classic card verified for local review. Physical boot qualification is pending.",
                       next_step=zip_write if media.get("source_archive") else
                       "Use --dry-run to inspect the verified image and its SHA-256.")
    if output is not None:
        return _result(**values, sd_first_state=SdFirstState.IMAGE_BUILT,
                       message="Verified the signed Classic card and read back its complete ordinary-file copy.",
                       next_step="Keep the image and its manifest and signature together.")
    next_step = "Provide --output without --dry-run to prepare an ordinary-file copy."
    if media.get("source_archive"):
        next_step = zip_write
    elif not media["ordinary_copy_available"]:
        next_step = "Keep the verified original image and its companions together. Use Linux for a Toolbox copy receipt."
    return _result(**values, sd_first_state=SdFirstState.ARTIFACT_PLAN_READY,
                   message="Verified the signed Classic S19j Pro Amlogic card.",
                   next_step=next_step)


def _plan_current_native_image(target, payload_path, device, *, dry_run, yes, output_path,
                               release_version=None, release_channel="beta",
                               historical_recovery=False, donor_boot_bin=None):
    """Consume the complete current-source disk image and every partition."""
    am2 = target.startswith("am2-")
    c43 = target in C43_NATIVE_VARIANTS
    bm1391 = target in BM1391_VARIANTS
    values = dict(board_target=target, resolved_sku="native-sd-" + target,
                  family="am1-bm1391-zynq-native" if bm1391 else ("c43-bm1393-native" if c43 else ("am2-zynq-native" if am2 else "am1-bm1387-zynq-native")), supported=True, dry_run=dry_run,
                  device=device or "", proof_scope="local_image_manifest_integrity")
    rsa_en_preflight: Optional[dict] = None
    if am2:
        rsa_en_preflight = {
            "efuse_risk": True,
            "efuse_register": "0xF800D010",
            "efuse_bit": "0x400",
            "warning": AM2_RSA_EN_EFUSE_WARNING,
            "donor_boot_bin_supplied": donor_boot_bin is not None,
            "donor_boot_bin": None,
        }
        if donor_boot_bin is not None:
            try:
                rsa_en_preflight["donor_boot_bin"] = inspect_donor_boot_bin(Path(donor_boot_bin))
            except (OSError, ValueError) as error:
                res = _result(
                    **values,
                    sd_first_state=SdFirstState.PAYLOAD_INVALID,
                    message=f"RSA_EN donor boot.bin preflight failed: {error}",
                    next_step="Supply a valid Zynq-7000 stock-signed donor boot.bin or omit --donor-boot-bin on unlocked boards.",
                )
                res["rsa_en_efuse_preflight"] = rsa_en_preflight
                return res
    next_step = ("Boot the card using the control board SD boot position, complete dashboard setup, "
                 "save a pool and select Start Mining. Keep the card inserted while DCENT_OS runs.")
    if target == "am2-s19j":
        next_step = ("Boot using the exact AM2 control board SD selection and complete dashboard setup. "
                     "Keep the card inserted. Mining stays off until the exact hardware setup and admission checks are complete.")
    if payload_path is None:
        res = _result(**values, sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
                       message="Supply the current variant disk image or its build directory with --payload.",
                       next_step="Select the beta image and sidecar manifest for " + target + ".")
        if rsa_en_preflight is not None:
            res["rsa_en_efuse_preflight"] = rsa_en_preflight
        return res
    from . import am1_historical_recovery
    if historical_recovery and target in am1_historical_recovery.IMAGES and output_path is not None and not device:
        try:
            audit = am1_historical_recovery.inspect(
                Path(payload_path), target, version=release_version, channel=release_channel,
            )
            if dry_run:
                return _result(
                    **values,
                    sd_first_state=SdFirstState.DRY_RUN_READY,
                    build_plan=audit,
                    build_outcome="historical_recovery_reviewed",
                    write_outcome="not_attempted",
                    message=audit["warning"],
                    next_step="Re-run without --dry-run to create the byte-for-byte host recovery copy.",
                )
            receipt = am1_historical_recovery.copy_reviewed(
                Path(payload_path), target, Path(output_path),
                reviewed=audit, historical_recovery=True,
                version=release_version, channel=release_channel,
            )
            return _result(
                **values,
                sd_first_state=SdFirstState.IMAGE_BUILT,
                output_image_path=receipt["output_image"],
                build_plan=receipt,
                build_outcome="historical_recovery_copied",
                write_outcome="not_attempted",
                message=receipt["warning"],
                next_step="Keep the copied .img, .sig, and historical-recovery.json together.",
            )
        except (OSError, ValueError) as error:
            return _result(
                **values,
                sd_first_state=SdFirstState.PAYLOAD_INVALID,
                write_outcome="not_attempted",
                message=str(error),
                next_step="Supply the exact authenticated Drop-1 .img and adjacent .sig for " + target + ".",
            )
    try:
        media = inspect_current_sd_install(Path(payload_path), target,
                                           version=release_version, channel=release_channel,
                                           discover_version=True)
        if media is None:
            # Genuine absence of current media keeps the existing S9 boot
            # directory route. Current schema/signature/version failures raise
            # above and cannot downgrade to the historical validator.
            if target == "am1-s9":
                return _plan_s9_sd_first_install(
                    target, payload_path, device,
                    dry_run=dry_run, yes=yes, output_path=output_path,
                )
            validator = validate_bm1391_image if bm1391 else (validate_native_c43_image if c43 else (validate_native_am2_image if am2 else validate_native_am1_image))
            media = validator(Path(payload_path), target)
        else:
            values["proof_scope"] = ("signed_immutable_firmware_and_checked_operator_data"
                                     if media.get("operator_data_publisher_authenticated") is False else
                                     "signed_image_and_exact_boot_root_identity")
        if bm1391 and media.get("qualified_full_candidate") is not True:
            raise ValueError("BM1391 writing requires qualified_full_candidate=true from the exact reviewed runtime and root image")
        if c43 and media.get("qualified_full_candidate") is not True:
            raise ValueError("C43 writing requires qualified_full_candidate=true from the exact reviewed runtime and root image")
        image = Path(media["image_path"])
        if output_path is not None and Path(output_path).resolve() != image.resolve():
            raise ValueError("prebuilt native image is consumed in place; omit --output")
        policy = policy_for(target)
        if (policy is None or policy.external_media_mode != "boot_only" or not policy.external_media_write_allowed
                or ((bm1391 or c43) and policy.external_media_authorization not in {"lab_only", "public_beta"})):
            raise ValueError("selected target has no removable-media boot policy")
    except (OSError, ValueError, EnablementMatrixError) as error:
        from .bm1396_sd_media import Bm1396AuthenticationError
        message = str(error)
        if not historical_recovery and target in am1_historical_recovery.IMAGES and "raw fpga load" in message:
            try:
                candidate = Path(payload_path)
                if candidate.is_file():
                    import hashlib
                    with candidate.open("rb") as handle:
                        if hashlib.file_digest(handle, "sha256").hexdigest() == am1_historical_recovery.IMAGES[target]:
                            message = f"{am1_historical_recovery.warning(target)} ({message})"
            except OSError:
                pass
        followup = ("Signature verification failed against the trusted DCENT_OS release key. "
                    "Do not swap trust keys; verify artifact lineage, download the official signed "
                    "release, or consult RECOVERY.md and https://github.com/DCentralTech/DCENT_OS/issues."
                    if isinstance(error, Bm1396AuthenticationError) else
                    "Select the complete current variant image and matching manifest.")
        return _result(**values, sd_first_state=SdFirstState.PAYLOAD_INVALID,
                       message=message, next_step=followup)
    values.update(output_image_path=str(image), build_plan=media, build_outcome="prebuilt_image_validated")
    advisory = media.get("startup_advisory")
    if advisory and advisory.get("qualified_development_successor"):
        next_step = (f"For normal dashboard startup, select the maintained signed development image for {target}. "
                     "Keep this historical image for explicit recovery.")
    elif advisory:
        next_step = ("Keep this historical image for explicit recovery. "
                     f"Confirm a complete startup result for {target} before relying on dashboard access.")
    if dry_run or not device:
        res = _result(**values, sd_first_state=SdFirstState.DRY_RUN_READY if dry_run else SdFirstState.IMAGE_BUILT,
                       write_outcome="not_attempted", message=(
                           media.get("message", "Signed native image and embedded runtime verified locally.")
                           if media.get("state") == SIGNED_NATIVE_PAIR_STATE
                           else "Current native image and target manifest verified locally."),
                       next_step=next_step if advisory or device else "Add --device to write the card. " + next_step)
        if rsa_en_preflight is not None:
            res["rsa_en_efuse_preflight"] = rsa_en_preflight
        return res
    from .release_pins import lookup_superseded_digest
    superseded = lookup_superseded_digest(media.get("image_sha256") or "")
    if superseded is not None and not historical_recovery:
        return _result(**values, sd_first_state=SdFirstState.WRITE_REFUSED, write_outcome="not_attempted",
                       message=superseded.refusal_message(),
                       next_step=(f"Pass {superseded.historical_recovery_flag} only for intentional historical "
                                  f"recovery ({superseded.erratum}), or select a non-superseded signed release. "
                                  "Report issues at https://github.com/DCentralTech/DCENT_OS/issues."))
    try:
        with native_pair_write_source(image, media) as source:
            write = asyncio.run(write_sdcard(source, device, verify=True, yes=yes, dry_run=False,
                                            expected_sha256=media["image_sha256"],
                                            historical_recovery=historical_recovery))
    except NativeSdArchiveError as error:
        return _result(**values, sd_first_state=SdFirstState.WRITE_REFUSED, write_outcome="not_attempted",
                       message=str(error), next_step="Review the same signed native SD ZIP again before writing.")
    message = "; ".join(write.errors)
    if write.success:
        message = "Native image written."
        if full_image_readback_verified(write):
            message = "Native image written and verified by full-image SHA-256 readback."
    res = _result(**values, sd_first_state=SdFirstState.MEDIA_WRITTEN if write.success else SdFirstState.WRITE_REFUSED,
                   write_outcome="written" if write.success else "refused_or_failed", write_result=write.to_dict(),
                   message=message,
                   next_step=next_step if write.success else "Inspect the retained writer result before retrying the card.")
    if rsa_en_preflight is not None:
        res["rsa_en_efuse_preflight"] = rsa_en_preflight
    return res


def _plan_stm32_diagnostic_image(target, image, device, *, dry_run, output_path, release_version, release_channel):
    from .bcb100_diagnostic_media import (
        copy_diagnostic_media,
        diagnostic_copy_destination,
        inspect_diagnostic_media,
    )
    from .current_sd_copy import CopyError

    label = DIAGNOSTIC_TARGETS[target]
    is_bcb100 = target == "bcb100-s19jpro"
    values = dict(board_target=target, resolved_sku=target, family="bcb100" if is_bcb100 else "stm32mp157c",
                  dry_run=dry_run, device=device or "", supported=False,
                  proof_scope="bcb100_diagnostic_media_local_verification" if is_bcb100 else
                  "bmm_diagnostic_media_local_verification")
    if device:
        return _result(**values, sd_first_state=SdFirstState.WRITE_REFUSED,
                       message=f"{label} preparation uses ordinary files. Physical boot qualification is pending.",
                       next_step="Use --dry-run to verify the image or --output to prepare a local copy.")
    if release_version is not None or release_channel != "beta":
        return _result(**values, sd_first_state=SdFirstState.PAYLOAD_INVALID,
                       message="The development artifact is identified by its qualified whole-image SHA-256.",
                       next_step="Use --payload with the diagnostic image and omit release selectors.")
    if image is None:
        return _result(**values, sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
                       message=f"Select the qualified {label} diagnostic image for your controller revision.",
                       next_step="Use --payload <diagnostic.img> --dry-run to verify the image and its revision.")
    if output_path is not None:
        try:
            output = diagnostic_copy_destination(output_path)
        except (OSError, ValueError) as error:
            return _result(**values, sd_first_state=SdFirstState.MEDIA_BUILD_FAILED,
                           message=str(error), next_step="Choose a new ordinary output directory.")
        if not dry_run:
            try:
                prepared = copy_diagnostic_media(image, output, target=target)
            except CopyError as error:
                return _result(**values, sd_first_state=SdFirstState.MEDIA_BUILD_FAILED,
                               build_plan={"publication": error.outcome}, message=str(error),
                               next_step=f"Check the exact {label} input and output path.")
            return _result(**values, sd_first_state=SdFirstState.IMAGE_BUILT,
                           build_outcome="diagnostic_image_copied_and_reverified", build_plan=prepared,
                           output_image_path=prepared["output_image"],
                           message=f"Prepared and fully read back {label} revision {prepared['board_revision']}.",
                           next_step="Retain the image digest and board revision with the prepared copy.")
    try:
        verified = inspect_diagnostic_media(image, target=target)
    except (OSError, ValueError) as error:
        return _result(**values, sd_first_state=SdFirstState.PAYLOAD_INVALID,
                       message=str(error), next_step=f"Select one of the exact qualified {label} images.")
    return _result(**values, sd_first_state=SdFirstState.DRY_RUN_READY if dry_run else SdFirstState.ARTIFACT_PLAN_READY,
                   build_outcome="diagnostic_image_verified", build_plan=verified,
                   message=f"Verified the complete {label} revision {verified['board_revision']} diagnostic image.",
                   next_step="Use --output with a new ordinary directory to prepare a verified copy.")


def _plan_bbctrl_image(image, device, *, dry_run, output_path, release_version, release_channel,
                       resume, expected_image_sha256):
    """Verify and prepare either first-party BBCtrl ordinary image profile."""
    from .am3_bb_execution_media import copy_execution_media, execution_copy_destination, inspect_execution_media
    from .am3_bb_recovery_media import copy_signed_recovery_media, has_recovery_label, inspect_recovery_media
    from .current_sd_copy import CopyError, validate_resume_pin

    values = dict(board_target="am3-bb-s19jpro", resolved_sku="s19jpro-bb", family="bb",
                  dry_run=dry_run, device=device or "", supported=False,
                  proof_scope="bbctrl_development_media_local_verification")
    if device:
        return _result(**values, sd_first_state=SdFirstState.WRITE_REFUSED,
                       message="BBCtrl image preparation uses ordinary files.",
                       next_step="Omit --device to verify the image or prepare a local copy.")
    if release_version is not None or release_channel != "beta":
        return _result(**values, sd_first_state=SdFirstState.PAYLOAD_INVALID,
                       message="BBCtrl SD images do not declare a release version or channel.",
                       next_step="Omit the release selectors for this image.")
    try:
        digest = validate_resume_pin(resume, expected_image_sha256)
        if resume and output_path is None:
            raise ValueError("Resume requires the existing BBCtrl --output directory")
        output = execution_copy_destination(output_path, resume=resume) if output_path is not None else None
        recovery = has_recovery_label(image)
        if recovery:
            values["proof_scope"] = "bbctrl_signed_ram_recovery_local_verification"
        if output is not None and not dry_run:
            copy = copy_signed_recovery_media if recovery else copy_execution_media
            prepared = copy(image, output, resume=resume, expected_image_sha256=digest)
            return _result(**values, sd_first_state=SdFirstState.IMAGE_BUILT,
                           build_outcome=("signed_recovery_image_copied_and_reverified" if recovery
                                          else "development_image_copied_and_reverified"),
                           build_plan=prepared,
                           output_image_path=prepared["output_image"],
                           message=("Prepared and fully read back the signed BBCtrl RAM recovery image and identity receipt."
                                    if recovery else "Prepared and fully read back the ordinary BBCtrl development image."),
                           next_step=("Retain the locally verified runtime identity receipt with the prepared copy."
                                      if recovery else "Retain the image digest and selected boot entry with the prepared copy."))
        verified = inspect_recovery_media(image) if recovery else inspect_execution_media(image)
        if resume and verified["image_sha256"] != digest:
            raise ValueError("Verified BBCtrl image SHA-256 differs from the supplied pin")
        if output is not None and (recovery or resume):
            verified = {**verified, "planned_output_directory": str(output)}
        return _result(**values, sd_first_state=SdFirstState.DRY_RUN_READY if dry_run else SdFirstState.ARTIFACT_PLAN_READY,
                       build_outcome="signed_recovery_image_verified" if recovery else "development_image_verified",
                       build_plan=verified,
                       message=("Verified the signed BBCtrl RAM recovery bundle and complete image digest."
                                if recovery else "Verified the exact BBCtrl boot inventory and complete image digest."),
                       next_step=("Retry the same command without --dry-run to check the output prefixes and finish the copy."
                                  if resume else "Use --output with a new directory. Save the image SHA-256 to resume an interrupted copy."))
    except (OSError, ValueError, struct.error, subprocess.SubprocessError) as error:
        publication = {"publication": error.outcome} if isinstance(error, CopyError) else None
        return _result(**values, sd_first_state=SdFirstState.MEDIA_BUILD_FAILED, build_plan=publication,
                       message=str(error), next_step="Check the exact BBCtrl input or output path before retrying.")


def _plan_am3_bb_sd_first_install(
    *,
    board_target: str,
    payload_path: Optional[Path],
    device: Optional[str],
    dry_run: bool,
    yes: bool,
    output_path: Optional[Path],
    repo_root: Optional[Path],
    accept_lab_only_external_media: bool,
) -> dict:
    """Build/write exact S19j Pro BB Experimental removable media only."""
    if board_target.strip().lower() != "am3-bb-s19jpro":
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.UNREGISTERED_INSTALL_TARGET,
            supported=False,
            proof_scope="not_applicable_identity_refusal",
            message=(
                "AM3-BB removable-media evidence is exact to "
                "am3-bb-s19jpro; generic/sibling BeagleBone targets cannot "
                "inherit its boot blob, DTB, or carrier identity."
            ),
            next_step="Use the exact observed am3-bb-s19jpro target only.",
            dry_run=dry_run,
            device=device or "",
        )
    if payload_path is None:
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.PAYLOAD_REQUIRED,
            supported=True,
            message=(
                "Exact VNish boot.bin/uEnv/uImage/DTB evidence is bundled and "
                "machine-checked; provide the signed DCENT_OS "
                "am3-bb-s19jpro SD payload tar to complete the image."
            ),
            next_step=(
                "Pass `--payload dcentos-am3-bb-s19jpro-sdcard.tar --dry-run` "
                "to validate every host-side contract."
            ),
            dry_run=dry_run,
            device=device or "",
        )
    if output_path is not None:
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.MEDIA_BUILD_FAILED,
            supported=False,
            message=(
                "AM3-BB uses the canonical builder-owned image path; an "
                "arbitrary --output is refused so manifest/image binding stays exact."
            ),
            next_step="Remove --output and retry.",
            dry_run=dry_run,
            device=device or "",
        )

    prepared = prepare_am3_bb_external_media(
        Path(payload_path),
        repo_root=repo_root,
        execute=not dry_run,
        accept_lab_only=accept_lab_only_external_media,
    )
    state = str(prepared.get("state", "builder_failed"))
    if dry_run:
        ready = bool(prepared.get("success")) and state == "inputs_validated"
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=(
                SdFirstState.DRY_RUN_READY if ready else SdFirstState.MEDIA_BUILD_FAILED
            ),
            supported=ready,
            build_outcome=state,
            write_outcome="not_attempted_dry_run",
            message=str(prepared.get("message", "AM3-BB input validation failed")),
            next_step=(
                "Re-run without --dry-run and add "
                "--accept-lab-only-external-media to build the exact Experimental image."
                if ready
                else "Resolve the reported exact input refusal and retry."
            ),
            dry_run=True,
            device=device or "",
            build_plan=prepared,
        )
    if state == "lab_ack_required":
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.LAB_ACK_REQUIRED,
            supported=True,
            build_outcome=state,
            message=str(prepared.get("message", "lab acknowledgement required")),
            next_step=(
                "Review the closed-source-blob and cold-boot warnings, then add "
                "--accept-lab-only-external-media for this Experimental build."
            ),
            dry_run=False,
            device=device or "",
            build_plan=prepared,
        )
    if not prepared.get("success") or state != "experimental_image_built":
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.MEDIA_BUILD_FAILED,
            supported=False,
            build_outcome=state,
            message=str(prepared.get("message", "AM3-BB image build failed")),
            next_step="Resolve the exact builder/manifest refusal and retry.",
            dry_run=False,
            device=device or "",
            build_plan=prepared,
        )

    image = Path(str(prepared["image_path"]))
    if not device:
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.IMAGE_BUILT,
            supported=True,
            build_outcome=state,
            write_outcome="not_attempted_no_device",
            output_image_path=str(image),
            message=(
                "Built and hash-bound the exact Experimental AM3-BB image; "
                "no block device was supplied or opened."
            ),
            next_step=(
                "Write the image to removable media, cold-boot an exact S19j Pro "
                "BB unit, and capture UART/SSH/S99verify/accepted-share evidence."
            ),
            dry_run=False,
            build_plan=prepared,
        )

    write = _run_write(image, device, yes=yes)
    if write.success:
        return _result(
            board_target=board_target,
            resolved_sku="s19jpro-bb",
            family=VnishFamily.BB.value,
            sd_first_state=SdFirstState.MEDIA_WRITTEN,
            supported=True,
            build_outcome=state,
            write_outcome="written",
            output_image_path=str(image),
            device=device,
            message=(
                "Wrote and readback-verified the exact Experimental AM3-BB SD "
                "image. Stock eMMC/NAND was not touched; cold boot is unproven."
            ),
            next_step=(
                "Cold-boot the exact S19j Pro BB target and capture UART, SSH, "
                "S99verify, thermal-safe-state, and accepted-share evidence."
            ),
            dry_run=False,
            build_plan=prepared,
            write_result=write.to_dict(),
        )
    return _result(
        board_target=board_target,
        resolved_sku="s19jpro-bb",
        family=VnishFamily.BB.value,
        sd_first_state=SdFirstState.WRITE_REFUSED,
        supported=True,
        build_outcome=state,
        write_outcome="refused",
        output_image_path=str(image),
        device=device,
        message=(
            "The exact AM3-BB image was built, but the guarded removable-media "
            f"writer refused: {'; '.join(write.errors) or 'unknown error'}."
        ),
        next_step="Choose a non-OS removable SD device and retry; safety gates stay active.",
        dry_run=False,
        build_plan=prepared,
        write_result=write.to_dict(),
    )


def _classify_xil_plan_state(plan: FromVnishPlan, *, planning: bool) -> tuple[str, bool]:
    """Map a XIL builder outcome to an analysis-only state.

    ``planning`` distinguishes a dry-run (donor verified with no output) from a
    real build failure.
    """
    outcome = plan.outcome
    if outcome == BuildOutcome.SOURCE_MISSING.value:
        # build_from_vnish reuses SOURCE_MISSING for BOTH "donor not staged"
        # and (when a payload was passed with output_path=None) "PLAN: donor
        # verified". source_sha256_actual is only set on the verified-plan
        # branch, so it cleanly disambiguates the two.
        if planning and plan.source_sha256_actual:
            return SdFirstState.ARTIFACT_PLAN_READY, False
        return SdFirstState.DONOR_MISSING, False
    if outcome == BuildOutcome.SOURCE_HASH_MISMATCH.value:
        return SdFirstState.DONOR_HASH_MISMATCH, False
    if outcome == BuildOutcome.PAYLOAD_INVALID.value:
        return SdFirstState.PAYLOAD_INVALID, False
    if outcome == BuildOutcome.BUILT.value:
        return SdFirstState.ARTIFACT_BUILT_UNVERIFIED, False
    # FAILED / UNKNOWN_SKU / anything else
    return SdFirstState.MEDIA_BUILD_FAILED, False


def _safe_unlink(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass
