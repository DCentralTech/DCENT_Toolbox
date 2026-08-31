# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Zynq C55/C71 (S9/S17/S19 XIL) July-2019+ locked-stock unlock STATE assessor.

WAVE1-DISCOVERY-SYNTHESIS.md §6.1 (Zynq strategy) + UNLOCK-4. This module does
NOT add a new unlock — it is the honest *state-of-the-vector* assessor that
ties together the three Zynq unlock routes already in the toolbox and reports,
per route, whether it is WORKING / PARTIAL / PATCHED / EVIDENCE_GAP, plus the
precise residual RE work needed to promote each to PROVEN. The install planner
consumes this to choose a route (or fall back to SD) instead of trial-and-
erroring on the wire.

------------------------------------------------------------------------------
THE THREE ZYNQ ROUTES + THEIR CURRENT STATE
------------------------------------------------------------------------------
1. CGI-overwrite signature bypass (``unlocks.signature_bypass``):
   * WORKS on Gen-1 (pre-July-2019) firmware — the stock upgrade.cgi runs your
     runme.sh directly, zero RSA. Live-confirmed on `.206` (Jul-1-2019 build).
   * PATCHED on Jul-31-2019+ (Gen-2): the CGI added
     ``openssl dgst -sha256 -verify /etc/bitmain-pub.pem`` → uploads return
     "Cannot Find Signature!!!". The overwrite no longer lands.

2. runme.sh patcher (``unlocks.signature_bypass.build_july2019_bypass``):
   * PROVEN (2026-06-02) for the exact Jul-31-2019 build. The VNish Unlocker2
     ``signature.exe`` first-stage payload is now fully reproducible: the .NET
     AES-256-CBC derivation was cracked in ``unlocks.unlocker2_decrypt`` —
     password SHA256(UTF8("error")), 8-byte salt 0105060406090108,
     PBKDF2-SHA1(1000), sequential key32+iv16, with a base64-text wrapper —
     decrypting to a verified tar.gz containing ``runme.sh``. The old
     gap (G-R11-8-D: "the IV has a .NET-specific quirk that blocks block-0
     decrypt") is CLOSED. Non-exact Jul-2019 variants stay conservative
     (live Jul-30 returned "Cannot Find Signature!!!").

3. network_diag.cgi ping-injection RCE (``unlocks.network_diag_injection``):
   * The strongest REMOTE vector on stock Zynq. ``_ant_ipaddress`` is passed
     unsanitised into ``ping $value -c 6`` → inline command execution as root,
     and it does NOT trigger a reboot (unlike the CVE-2018-11220 hostname/
     restore path, which reboots on any POST on Jul-2019 fw). Source-backed +
     strongly evidenced for generic stock Zynq; still an evidence-gap on stock
     S21/Amlogic (different CGI corpus). Once you have inline RCE you simply
     re-enable dropbear and SSH-flash — no signature defeat needed at all.

Underlying HARDWARE truth (why SD is the ~100% fallback): the Zynq-7000
``RSA_EN`` eFuse is NOT burned on S9-class boards, so **SD-card boot bypasses
ALL signature checks at the hardware level**. Any Zynq cell that fails the web
routes is still flashable via SD — that's a rail-shift, not "unflashable".

------------------------------------------------------------------------------
WHAT THIS MODULE DOES vs DOES NOT DO
------------------------------------------------------------------------------
DOES (pure, unit-testable, no I/O):
  * Per-route status enum + a resolver that, given the detected firmware
    generation, returns the ordered route preference + each route's state and
    the residual RE gap.
  * An honest "is the runme.sh patcher PROVEN yet?" predicate driven by whether
    the Unlocker2 IV-derivation is closed (default: NOT closed).
  * A recommended-cascade builder (which routes to try, in order, with SD as
    the terminal fallback) carrying proof-ladder vocabulary.

DOES NOT:
  * Contact any miner, upload any payload, or claim a unit is unlocked. SSH
    open after a route IS the unlock proof (that lives in the live `unlock`
    command); this module only assesses *which route to try and how confident
    we are*.

D-Central Technologies, 2026 — Wave-3 UNLOCK-4.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from dcent_toolbox.locked_install import (
    PROOF_BLOCKED,
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_EVIDENCE_GAP,
    PROOF_PLAN_ONLY,
)


class ZynqFwGen(str, Enum):
    """Detected Zynq stock-firmware signature-validator generation."""

    GEN1_NO_SIG = "gen1_no_sig"        # pre-July-2019: no RSA at all
    GEN1_JUL1_PREPATCH = "gen1_jul1"   # Jul-1-2019 transitional (CGI-OW still works)
    GEN2_SHELL_RSA = "gen2_shell_rsa"  # Jul-31-2019+: openssl-in-shell RSA wall
    UNKNOWN = "unknown"


class RouteState(str, Enum):
    """State of a single unlock route on the detected firmware."""

    WORKING = "working"            # proven to land on this generation
    PARTIAL = "partial"            # lands on some variants; not yet PROVEN
    PATCHED = "patched"            # firmware closed this route
    EVIDENCE_GAP = "evidence_gap"  # plausible but unproven on this corpus
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True)
class RouteAssessment:
    """Per-route verdict + the residual RE gap (if any)."""

    route_id: str                  # "cgi_overwrite" | "runme_patcher" | "ping_injection" | "sd_boot"
    state: RouteState
    triggers_reboot: bool
    summary: str
    residual_gap: str = ""         # what closes PARTIAL/EVIDENCE_GAP → PROVEN

    def to_dict(self) -> dict:
        return {
            "route_id": self.route_id,
            "state": self.state.value,
            "triggers_reboot": self.triggers_reboot,
            "summary": self.summary,
            "residual_gap": self.residual_gap,
        }


# The RE gap that promotes the runme.sh patcher from PARTIAL → PROVEN.
# CLOSED 2026-06-02 — see unlocker2_iv_derivation_closed() below.
UNLOCKER2_IV_DERIVATION_GAP = ""


# ─── 2026-08-27 armada (B2): S17-family install-model route inputs ─────────
#
# A2 distilled the per-unit install matrix for the BM1397 17 family:
#   * SD-first trial boot works for EVERY unit (stock NAND u-boot chain-loads
#     the SD payload via uenvcmd; zero NAND writes; eFuse state irrelevant;
#     `boot_stock` FAT flag escapes).
#   * Full-chain NAND A/B install needs the per-unit boot-chain lock CLEAR
#     (EFUSE_STATUS @ 0xF800D010 bit 0x400; unlock word 0xDF0D @ 0xF800D004
#     is documented but NEVER written by DCENT tools).
#   * eFuse-locked units still get the VNish-model ramdisk-swap route
#     (replace mtd1/mtd4 only, keep the signed stock BOOT.bin/uImage).
RAMDISK_SWAP_ROUTE_ID = "ramdisk-swap-stock-am2-s17-lab"
RAMDISK_SWAP_PARTITIONS = ("mtd1", "mtd4")


def s17_family_install_routes(boot_chain_lock: str) -> tuple[str, ...]:
    """Ordered route preference for a stock BM1397 17-series unit.

    ``boot_chain_lock`` is the fingerprinter's EFUSE_STATUS interpretation:
    "unlocked", "locked", or "" (unreadable — fail toward the routes that do
    not depend on it). Pure; host-testable; contacts nothing.
    """
    routes = ["sd_trial"]
    if boot_chain_lock == "locked":
        # Keep the signed stock boot chain; swap only the ramdisk.
        routes.append(RAMDISK_SWAP_ROUTE_ID)
    else:
        # Unlocked OR unreadable: the full-chain A/B candidate is listed but
        # remains lab-gated; unreadable deliberately does not unlock it.
        routes.append("nand_ab_sysupgrade_lab")
        if boot_chain_lock == "":
            routes.append(RAMDISK_SWAP_ROUTE_ID)
    return tuple(routes)


def unlocker2_iv_derivation_closed() -> bool:
    """Is the Unlocker2 IV-derivation gap closed?

    TRUE since 2026-06-02 — the VNish Unlocker2 first-stage payload decrypts.

    The full construction was reverse-engineered from the bundled .NET
    assembly's ``Cipher.Decrypt`` IL inside the real in-repo
    ``signature.exe`` and verified to produce a VALID tar.gz:

      * password   = SHA256(UTF8("error"))  (32-byte digest, NOT "a"*32)
      * salt       = 01 05 06 04 06 09 01 08  (8-byte InitializeArray field,
                     metadata token 0x04000004 — NOT the 32-byte F21CE068...)
      * iterations = 1000  (PBKDF2-HMAC-SHA1, NOT 4518)
      * key = GetBytes(32), IV = GetBytes(16) sequential from the same stream
      * AES-256-CBC / PKCS7, then the plaintext is a base64 STRING →
        base64-decode → gzip (1f 8b 08 00) → tar.gz.

    Verified output: gzip magic 0x1f8b0800; 6,407-byte inner tar.gz
    (SHA256 bee3710a0b241854852f80ff8d246f71c6f47a4822218693b6eeaf80fea16b96)
    whose members include ``runme.sh`` (the patcher, mode 0755), ``ubi_info``,
    ``version_number`` (V1.3.56), and the VNish ``cert.pem`` / ``fw.tar.gz``
    chain. Implementation: ``unlocks.unlocker2_decrypt.decrypt_payload`` /
    ``decrypt_unlocker2``. Regression test:
    ``tests/test_unlocker2_iv_crack.py`` decrypts the real binary and asserts
    the tar.gz + runme member (skips cleanly when the binary is absent).

    Kept as a function (not a constant) so the predicate is a single, testable,
    easily-overridable seam.
    """
    return True


def assess_routes(fw_gen: ZynqFwGen) -> tuple[RouteAssessment, ...]:
    """Assess all four Zynq routes for the detected firmware generation."""
    iv_closed = unlocker2_iv_derivation_closed()

    cgi_state = {
        ZynqFwGen.GEN1_NO_SIG: RouteState.WORKING,
        ZynqFwGen.GEN1_JUL1_PREPATCH: RouteState.WORKING,
        ZynqFwGen.GEN2_SHELL_RSA: RouteState.PATCHED,
        ZynqFwGen.UNKNOWN: RouteState.EVIDENCE_GAP,
    }[fw_gen]

    if fw_gen in (ZynqFwGen.GEN1_NO_SIG, ZynqFwGen.GEN1_JUL1_PREPATCH):
        runme_state = RouteState.NOT_APPLICABLE  # CGI-overwrite already wins
        runme_gap = ""
    elif fw_gen is ZynqFwGen.GEN2_SHELL_RSA:
        runme_state = RouteState.WORKING if iv_closed else RouteState.PARTIAL
        runme_gap = "" if iv_closed else UNLOCKER2_IV_DERIVATION_GAP
    else:
        runme_state = RouteState.EVIDENCE_GAP
        runme_gap = UNLOCKER2_IV_DERIVATION_GAP

    # Ping injection is firmware-generation-independent on stock Zynq (it's a
    # CGI input-sanitisation bug, not a signature path) and is the strongest
    # remote vector; evidence-gap only off the Zynq corpus (S21/Amlogic).
    ping = RouteAssessment(
        route_id="ping_injection",
        state=RouteState.WORKING if fw_gen is not ZynqFwGen.UNKNOWN else RouteState.EVIDENCE_GAP,
        triggers_reboot=False,
        summary=(
            "network_diag.cgi _ant_ipaddress unsanitised → inline root RCE, no "
            "reboot. Strongest remote vector; re-enable dropbear then SSH-flash. "
            "No signature defeat needed."
        ),
        residual_gap=(
            "" if fw_gen is not ZynqFwGen.UNKNOWN
            else "Confirm network_diag.cgi presence/behavior on this exact build."
        ),
    )

    cgi = RouteAssessment(
        route_id="cgi_overwrite",
        state=cgi_state,
        triggers_reboot=False,
        summary=(
            "Replace upgrade.cgi via the upload mechanism. WORKS on Gen-1 / "
            "Jul-1 pre-patch; PATCHED on Jul-31+ (openssl RSA wall → 'Cannot "
            "Find Signature!!!')."
        ),
        residual_gap="",
    )

    runme = RouteAssessment(
        route_id="runme_patcher",
        state=runme_state,
        triggers_reboot=False,
        summary=(
            "Upload ubi_info+runme.sh patcher the stock CGI executes. PROVEN "
            "only once the Unlocker2 first-stage payload is reproducible."
            if runme_state in (RouteState.PARTIAL, RouteState.EVIDENCE_GAP)
            else "runme.sh patcher (Unlocker2 IV-derivation closed → reproducible)."
        ),
        residual_gap=runme_gap,
    )

    # SD-card boot — the hardware-level ~100% fallback (RSA_EN eFuse unburned).
    sd = RouteAssessment(
        route_id="sd_boot",
        state=RouteState.WORKING,
        triggers_reboot=True,  # requires power-cycle with SD inserted
        summary=(
            "SD-card boot bypasses ALL signature checks at the hardware level "
            "(Zynq RSA_EN eFuse NOT burned on S9-class). Terminal fallback when "
            "every web route fails — a rail-shift, not 'unflashable'. "
            "Physical access required."
        ),
        residual_gap=(
            "AM2/S19-class Zynq SD images are board-target-gated; confirm via "
            "'dcent sdcard matrix' / flash-readiness before use."
        ),
    )

    return (cgi, runme, ping, sd)


@dataclass(frozen=True)
class ZynqUnlockCascade:
    """Ordered cascade recommendation + proof-ladder envelope."""

    fw_gen: ZynqFwGen
    ordered_routes: tuple[str, ...]   # route_ids in try-order
    assessments: tuple[RouteAssessment, ...]
    proof_ladder_state: str
    device_contact: str = "none"
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "fw_gen": self.fw_gen.value,
            "ordered_routes": list(self.ordered_routes),
            "assessments": [a.to_dict() for a in self.assessments],
            "proof_ladder_state": self.proof_ladder_state,
            "device_contact": self.device_contact,
            "detail": self.detail,
        }


def recommend_cascade(fw_gen: ZynqFwGen) -> ZynqUnlockCascade:
    """Recommend the route try-order for a detected Zynq firmware generation.

    Order doctrine:
      * Gen-1 / Jul-1 pre-patch: cgi_overwrite first (proven, fastest), SD last.
      * Gen-2 (Jul-31+): ping_injection first (strongest remote, no reboot,
        firmware-gen-independent), then runme_patcher (PARTIAL until IV gap
        closes), then SD as the hardware-level terminal fallback.
      * Unknown: lead with SD readiness messaging; web routes are evidence-gap.

    Plan-only / report-only: this NEVER contacts the unit. The live `unlock`
    command runs the actual cascade behind its own --yes gate.
    """
    assessments = assess_routes(fw_gen)
    by_id = {a.route_id: a for a in assessments}

    if fw_gen in (ZynqFwGen.GEN1_NO_SIG, ZynqFwGen.GEN1_JUL1_PREPATCH):
        order = ("cgi_overwrite", "ping_injection", "sd_boot")
        detail = "Gen-1 / Jul-1 pre-patch: CGI-overwrite proven; SD fallback."
        proof = PROOF_PLAN_ONLY
    elif fw_gen is ZynqFwGen.GEN2_SHELL_RSA:
        order = ("ping_injection", "runme_patcher", "sd_boot")
        runme = by_id["runme_patcher"]
        if runme.state is RouteState.PARTIAL:
            detail = (
                "Jul-31+ RSA wall: lead with ping-injection (proven remote RCE, "
                "no reboot). runme.sh patcher is PARTIAL until the Unlocker2 "
                "IV-derivation lands; SD-card boot is the ~100% hardware fallback."
            )
        else:
            detail = (
                "Jul-31+ RSA wall: ping-injection + (now-PROVEN) runme.sh "
                "patcher; SD fallback."
            )
        proof = PROOF_PLAN_ONLY
    else:
        order = ("sd_boot", "ping_injection", "cgi_overwrite", "runme_patcher")
        detail = (
            "Unknown firmware generation: web routes are evidence-gap — fingerprint "
            "the build (system_filesystem_version) first; SD readiness leads."
        )
        proof = PROOF_EVIDENCE_GAP

    return ZynqUnlockCascade(
        fw_gen=fw_gen,
        ordered_routes=order,
        assessments=assessments,
        proof_ladder_state=proof,
        detail=detail,
    )


__all__ = [
    "ZynqFwGen",
    "RouteState",
    "RouteAssessment",
    "UNLOCKER2_IV_DERIVATION_GAP",
    "unlocker2_iv_derivation_closed",
    "assess_routes",
    "ZynqUnlockCascade",
    "recommend_cascade",
]
