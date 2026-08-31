# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bitmain Amlogic A113D (C76/C81/C83/CBE) USB-OTG downgrade-unlock planner.

THE MARQUEE LOCKED-INSTALL DIFFERENTIATOR (WAVE1-DISCOVERY-SYNTHESIS.md §6.1).
Braiins, LuxOS, and VNish ALL require an out-of-band hardware unlock kit on
modern locked Amlogic boards; an in-software / assisted unlock beats every
competitor on the exact unit they all fail.

------------------------------------------------------------------------------
MECHANISM (end to end), grounded in the public research
------------------------------------------------------------------------------
Bitmain locked Amlogic control boards in **March 2024**: the stock web-UI began
rejecting unsigned firmware and the Gen-3 compiled ``FileParser`` + signed
U-Boot wall (binary-confirmed in
research/security/2026-05-21-bitmain-signature-bypass-version-table.md
rows 11-13) is architecturally un-patchable from a CGI overwrite. So there is
NO web-signature bypass on a locked Amlogic unit.

The working answer is a *rail shift to USB-OTG*, NOT a signature defeat:

  1. The A113D exposes a micro-USB OTG port on the front panel. On Mar-2024 →
     Aug-2025 firmware that port is still live (BootROM / U-Boot world-mode +
     SD/OTG card-flash recovery).
  2. Flashing a **pre-lock recovery image** over OTG may downgrade the stock
     firmware date below the lock cutover, but only when the recovery artifact
     is independently proven to be for the exact A113D board/model.
  3. A pre-lock stock build no longer enforces the firmware lock → its web-UI
     again accepts an unsigned/third-party upgrade, and SSH/the signature-free
     upgrade path are restored.
  4. Persistent installation is a separate target capability decision. This
     module never chains an OTG result into a generic rootfs writer.

The held ``sd-recover-bmu-s19k-pro`` archive is a Zynq recovery image despite
its S19k filename and is therefore a negative sibling discriminator, not an
A113D recovery artifact. The held ``AML-19k-Pro`` package is an encrypted
vendor factory-SD full-erasure package; it is evidence/plan-only and is not a
validated input to this live burn driver. Consequently S19k-family OTG
downgrade/burn remains fail-closed until a dedicated validator proves an exact
A113D AML recovery bundle and its board compatibility.

There are TWO publicly-attested pre-lock recovery windows a board can be
downgraded INTO (ePIC's own microSD recovery guide publishes both): a
**pre-Feb-2024** stock build AND a **Jul-2024 .. Feb-2025** stock build. Either
is a valid downgrade target as long as it is genuinely below the firmware-lock
enforcement and model-matched. A board whose CURRENT stock sits in the
Jul-2024..Feb-2025 window is therefore NOT permanently locked — it can still be
SD/OTG-recovered with a compatible older Bitmain image — so a single Mar-2024
cutover must not misclassify it.

Two physical OTG sub-rails exist; this planner models both and picks by
evidence:

  * **SD/OTG card-flash** (simplest; what Zeus documents): a FAT32 TF card with
    the decompressed recovery firmware in an OTG reader on the micro-USB port;
    power on; the on-board recovery flow auto-applies; the **green LED going
    solid (~5 s) is the documented completion signal**. No PC tool. NOTE: this
    belongs to the OLDER SD-equipped board class. The late/fused-generation
    A113D boards have **no microSD slot** and SD is **not** in the A113 BootROM
    probe order (SPI NOR -> eMMC -> NAND -> USB). For a slot-less A113D variant
    the real recovery rail is the world-mode (maskrom/eMMC) lane below, NOT this
    SD card-flash sub-rail.
  * **aml_burn_tool / USB Burning Tool world-mode** (the eMMC-level burn): the
    host packs an Amlogic ``.img`` (``aml_image_v2_packer`` + ``aml_sdc_burn.ini``
    describing the partition/image list) and the BootROM/U-Boot speaks the
    Amlogic USB update protocol. NOTE: the official USB Burning Tool is a
    Windows-only GUI; the cross-platform CLI path is the community
    ``aml_burn_tool`` / ``pyamlboot`` lane. eFuse secure-boot does NOT block a
    *signed Bitmain recovery image* (we're flashing Bitmain's own older signed
    build, not a forged one) — that's why the downgrade works without the key.

**Sept-2025+ STOCK firmware disables the on-board microSD/OTG card-recovery
flow.** Whether this is a firmware-only change (the recovery handler/U-Boot
gadget/OTG PHY disabled — in principle re-flashable via eMMC if a non-USB
foothold existed) or an eFuse/BootROM-permanent USB disable is **UNPROVEN** in
public evidence: every vendor source (ePIC, VNish, Altair, Luxor, D-Central)
describes the Sept-2025 change in *firmware* terms, and ePIC's own guide states
verbatim that "microSD card access is blocked … those miners no longer support
this microSD card recovery method." The eFuse-permanent path is technically
real on A113X silicon (haxx.in) and is the **conservative assumption** we plan
against; the decisive test that would resolve it is a JP1-closed maskrom
enumeration on a bench unit (does VID ``1b8e:c003`` enumerate?). Either way the
block is **self-protecting** (there is no non-USB software foothold on a board
running Sept-2025+ stock: the Gen-3 compiled ``FileParser`` RSA + signed U-Boot
wall is binary-confirmed unpatchable from CGI), so the practical effect is the
same regardless of mechanism. This planner returns a hard BLOCKED verdict for a
unit RUNNING Sept-2025+ stock, never an optimistic "unlockable".

Crucially, the block bites only on a unit **RUNNING Sept-2025+ STOCK**. A board
carrying third-party CUSTOM firmware (or one never updated to Sept-2025 stock)
remains microSD/OTG-recoverable with a compatible old Bitmain image. So the
verdict keys on the OBSERVED running stock-firmware state where it is known — a
custom-firmware unit is NOT auto-BLOCKED on a manufacture-date heuristic.

**Anti-rollback RISK (independent downgrade-killer).** Bitmain may pair the
Sept-2025 build with an anti-rollback monotonic-counter eFuse (common with
secure boot). If so, even a correctly-delivered, model-matched, genuinely older
SIGNED Bitmain image can be REJECTED as too-old — a downgrade-killer that is
independent of the USB block and would also defeat an offline eMMC reflash even
when maskrom works. Treat any future eMMC-reflash attempt as gated on this, not
assumed to succeed.

------------------------------------------------------------------------------
WHAT THIS MODULE DOES vs DOES NOT DO
------------------------------------------------------------------------------
DOES (pure, unit-testable, no I/O):
  * Classify a detected Amlogic unit into an OTG-unlock verdict from its board
    variant + stock firmware date (UNLOCKABLE_OTG / CONDITIONAL / BLOCKED_USB_
    FUSED / EVIDENCE_GAP).
  * Build the ordered, operator-facing unlock PLAN (recovery image selection,
    OTG sub-rail, completion-signal expectation, post-unlock verification, then
    the chain-into-rootfs-window hand-off).
  * Construct the ``aml_sdc_burn.ini`` text + the ``aml_burn_tool`` argv for the
    world-mode sub-rail — as STRINGS — so they are reviewable + testable without
    any device.
  * Emit proof-ladder states + a confirmation gate.

LIVE EXECUTION BOUNDARY:
  * The pure classifier/plan builders above do not contact a unit. This module
    also exposes the bounded ``probe_maskrom_mode`` / ``drive_otg_burn`` driver,
    reached only through the separately gated orchestration layer.
  * S19k is refused before argv construction because no exact validated A113D
    recovery bundle is admitted; the held Zynq sibling and encrypted factory-SD
    full-erase package are not live-driver inputs.
  * A burn-tool success is NOT an unlocked-unit proof. The orchestration layer
    must separately observe a pre-lock firmware date and unsigned-upload
    acceptance; no S19k instance of that proof exists.

D-Central Technologies, 2026 — Wave-3 PB-8/T3.
"""

from __future__ import annotations

import shlex
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import Optional

from dcent_toolbox.locked_install import (
    LIVE_EXECUTION_BOUNDARY,
    PROOF_BLOCKED,
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_DRY_RUN_READY,
    PROOF_EVIDENCE_GAP,
    PROOF_PLAN_ONLY,
)


# ---------------------------------------------------------------------------
# Lock-window dates (public, community-attested; see module docstring + the
# version table doc). Conservative: the boundaries are inclusive on the locked
# side and we never treat an unknown date as pre-lock.
# ---------------------------------------------------------------------------

#: Amlogic firmware lock began with March 2024 shipments. NOTE this is a coarse
#: single cutover; the publicly-attested PRE-lock recovery WINDOWS a board can
#: be downgraded INTO are pre-Feb-2024 AND Jul-2024..Feb-2025 (see
#: ``PRE_LOCK_RECOVERY_WINDOWS``). A board CURRENTLY in the Jul-2024..Feb-2025
#: window is still SD/OTG-recoverable and must not be treated as permanently
#: locked.
AMLOGIC_LOCK_START = date(2024, 3, 1)
#: Sept-2025+ STOCK firmware disables the on-board microSD/OTG card-recovery
#: flow (no OTG/SD answer for a unit RUNNING that stock). Whether this is
#: firmware-only or an eFuse/BootROM-permanent USB disable is UNPROVEN; eFuse is
#: the conservative assumption. The enum value remains ``BLOCKED_USB_FUSED`` for
#: API/consumer/test stability — read it as "card-recovery disabled", not
#: "silicon-fused proven".
AMLOGIC_USB_BLOCK_START = date(2025, 9, 1)

#: Publicly-attested PRE-lock recovery-image WINDOWS (ePIC microSD recovery
#: guide). A recovery image whose firmware date falls in EITHER window is a
#: valid downgrade target (it is below the firmware-lock enforcement). Used to
#: model both windows in the unlock plan + to validate a downgrade target
#: without collapsing to a single Mar-2024 cutover. ``None`` upper bound on the
#: first window means "any date strictly before ``AMLOGIC_LOCK_START``".
PRE_LOCK_RECOVERY_WINDOWS: tuple[tuple[Optional[date], date], ...] = (
    # (inclusive-lower-or-None, exclusive-upper)
    (None, AMLOGIC_LOCK_START),                  # pre-Feb/Mar-2024 stock
    (date(2024, 7, 1), date(2025, 3, 1)),        # Jul-2024 .. Feb-2025 stock
)


def recovery_date_is_pre_lock(d: Optional[date]) -> bool:
    """True if a recovery-image firmware date lands in a valid pre-lock window.

    Conservative: ``None`` (unknown) is never pre-lock. Accepts BOTH the
    pre-Mar-2024 window AND the Jul-2024..Feb-2025 window — a single Mar-2024
    cutover would wrongly reject a perfectly valid Jul-2024..Feb-2025 downgrade
    target. The recovery image must STILL be model-matched + artifact-validated
    elsewhere; this only answers "is this date below the lock enforcement?".
    """
    if d is None:
        return False
    for lower, upper in PRE_LOCK_RECOVERY_WINDOWS:
        if (lower is None or d >= lower) and d < upper:
            return True
    return False


class OtgUnlockVerdict(str, Enum):
    """Net OTG-downgrade-unlock feasibility for a detected Amlogic unit."""

    #: Pre-lock stock (before Mar-2024) — not locked at all; web/SD rail works,
    #: no OTG downgrade needed. Reported so the planner redirects, not unlocks.
    NOT_LOCKED = "not_locked"
    #: Mar-2024 .. Aug-2025 stock (OR a board on custom firmware): locked-but-not-
    #: card-recovery-disabled, micro-USB/SD flow live → OTG downgrade works.
    UNLOCKABLE_OTG = "unlockable_otg"
    #: Unit RUNNING Sept-2025+ STOCK: the on-board microSD/OTG card-recovery flow
    #: is disabled by that stock firmware → no software/OTG path. (Enum name kept
    #: stable for consumers; mechanism — firmware-only vs eFuse-permanent — is
    #: UNPROVEN, eFuse is the conservative assumption.)
    BLOCKED_USB_FUSED = "blocked_usb_fused"
    #: Locked but date/variant unresolved → needs hardware to classify.
    EVIDENCE_GAP = "evidence_gap"


class OtgSubRail(str, Enum):
    """Which physical OTG recovery sub-rail to drive."""

    #: FAT32 TF card in an OTG reader on the micro-USB port; on-board recovery
    #: auto-applies; green-LED-solid is the completion signal. No PC tool.
    SD_OTG_CARD_FLASH = "sd_otg_card_flash"
    #: Host-driven Amlogic USB update protocol (aml_burn_tool / pyamlboot /
    #: Windows USB Burning Tool) writing the packed .img to eMMC.
    AML_BURN_TOOL_WORLD_MODE = "aml_burn_tool_world_mode"


@dataclass(frozen=True)
class AmlogicUnlockContext:
    """Host-side facts about the target Amlogic unit (no device contact).

    All fields are gathered by the existing fingerprint/preflight step; this
    planner consumes them and never probes the wire itself.
    """

    ip: str
    board_variant: str = ""          # C76 / C81 / C83 / CBE
    miner_model: str = ""            # "S19k Pro" / "S21" / ...
    stock_fw_date: Optional[date] = None   # parsed system_filesystem_version
    micro_usb_present: bool = True   # A113D boards have it unless fused off
    recovery_image_path: str = ""    # local pre-lock recovery .img / firmware
    recovery_image_model: str = ""   # model the recovery image is FOR
    # World-mode partition/image list for aml_sdc_burn.ini (name -> file).
    burn_image_parts: tuple[tuple[str, str], ...] = ()
    #: Whether THIS board physically has a microSD slot. The late/fused-
    #: generation A113D boards (S19-late / S21-class) have NO SD slot and SD is
    #: not in the A113 BootROM probe order — for those the real recovery rail is
    #: world-mode (maskrom/eMMC), never the SD/OTG card-flash sub-rail. Default
    #: True preserves the older SD-equipped board behaviour; set False (or use
    #: ``board_variant="CBE"``, the slot-less class) to route to world-mode.
    has_sd_slot: bool = True
    #: The OBSERVED running firmware label where the fingerprint knows it
    #: ("stock"/"stock_bitmain" = on stock Bitmain; "vnish"/"braiinsos"/"luxos"/
    #: "dcentos"/"custom" = on third-party firmware; "" = unknown). A board on
    #: CUSTOM firmware is NOT auto-BLOCKED by a Sept-2025 manufacture-date
    #: heuristic — only a unit RUNNING Sept-2025+ STOCK is card-recovery-disabled.
    running_firmware: str = ""


@dataclass(frozen=True)
class UnlockPlanStep:
    """One operator-facing step in the OTG unlock plan."""

    order: int
    title: str
    detail: str
    destructive: bool = False
    completion_signal: str = ""      # how the operator knows the step finished


@dataclass(frozen=True)
class AmlogicUnlockPlan:
    """The full plan + proof-ladder envelope for an OTG downgrade-unlock."""

    ip: str
    verdict: OtgUnlockVerdict
    sub_rail: Optional[OtgSubRail]
    proof_ladder_state: str
    confirmation_state: str
    device_contact: str = "none"
    steps: tuple[UnlockPlanStep, ...] = ()
    chains_into: str = ""            # next route once downgrade is proven
    caveats: tuple[str, ...] = ()
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "verdict": self.verdict.value,
            "sub_rail": self.sub_rail.value if self.sub_rail else None,
            "proof_ladder_state": self.proof_ladder_state,
            "confirmation_state": self.confirmation_state,
            "device_contact": self.device_contact,
            "chains_into": self.chains_into,
            "steps": [
                {
                    "order": s.order,
                    "title": s.title,
                    "detail": s.detail,
                    "destructive": s.destructive,
                    "completion_signal": s.completion_signal,
                }
                for s in self.steps
            ],
            "caveats": list(self.caveats),
            "detail": self.detail,
        }


# ---------------------------------------------------------------------------
# Classification (pure)
# ---------------------------------------------------------------------------


#: Running-firmware labels that mean "this board is on third-party CUSTOM
#: firmware" (NOT stock Bitmain). A custom-firmware board is microSD/OTG-
#: recoverable with a compatible old Bitmain image and must NOT be auto-BLOCKED
#: by the Sept-2025 manufacture-date heuristic — the Sept-2025 card-recovery
#: block bites only on a unit RUNNING Sept-2025+ STOCK.
_CUSTOM_FIRMWARE_LABELS = frozenset(
    {"vnish", "braiinsos", "braiins", "luxos", "dcentos", "dcent_os", "custom"}
)


def _running_on_custom_firmware(ctx: AmlogicUnlockContext) -> bool:
    return (ctx.running_firmware or "").strip().lower() in _CUSTOM_FIRMWARE_LABELS


def classify_otg_unlock(ctx: AmlogicUnlockContext) -> OtgUnlockVerdict:
    """Decide the OTG-unlock verdict from host-side facts only.

    Conservative doctrine (mirrors ``preflight.sig_bypass``): a unit we cannot
    confidently place resolves to ``EVIDENCE_GAP`` — never an optimistic
    "unlockable".

    Running-firmware nuance (ePIC-derived, 2026-06-02): the Sept-2025
    card-recovery block bites only on a unit RUNNING Sept-2025+ STOCK. A board
    on CUSTOM firmware (or never updated to Sept-2025 stock) stays
    microSD/OTG-recoverable, so a date >= Sept-2025 does NOT auto-BLOCK a
    custom-firmware unit; it is treated as already-opened and routed to the
    normal install path (``UNLOCKABLE_OTG``-equivalent — the downgrade rail is
    still available to it).
    """
    # S19k media/architecture authority is not established for this driver.
    # Apply the same refusal at the reusable classifier boundary so consumers
    # cannot advertise UNLOCKABLE_OTG while bypassing the plan builder.
    if _s19k_context_requires_validated_aml_bundle(ctx):
        return OtgUnlockVerdict.EVIDENCE_GAP

    if not ctx.micro_usb_present:
        # Explicitly known fused-off (e.g. CBE Sept-2025+ evidence) → no rail.
        return OtgUnlockVerdict.BLOCKED_USB_FUSED

    on_custom = _running_on_custom_firmware(ctx)

    if ctx.stock_fw_date is None:
        # A custom-firmware board with no resolvable stock date is NOT an
        # evidence gap for the BLOCK question — it is already opened and the
        # card-recovery rail is live. Treat as unlockable (downgrade-capable).
        return OtgUnlockVerdict.UNLOCKABLE_OTG if on_custom else OtgUnlockVerdict.EVIDENCE_GAP

    if ctx.stock_fw_date < AMLOGIC_LOCK_START:
        return OtgUnlockVerdict.NOT_LOCKED
    if ctx.stock_fw_date >= AMLOGIC_USB_BLOCK_START:
        # Sept-2025+ STOCK firmware disables the on-board card-recovery flow —
        # but ONLY for a unit RUNNING that stock. A board on custom firmware is
        # not card-recovery-disabled; its micro-USB/SD rail is live.
        if on_custom:
            return OtgUnlockVerdict.UNLOCKABLE_OTG
        return OtgUnlockVerdict.BLOCKED_USB_FUSED
    # Mar-2024 .. Aug-2025 inclusive: locked, micro-USB live → OTG downgrade.
    return OtgUnlockVerdict.UNLOCKABLE_OTG


#: Board variants with NO microSD slot (the late/fused-generation A113D class).
#: SD is not in the A113 BootROM probe order (SPI NOR -> eMMC -> NAND -> USB),
#: so the SD/OTG card-flash sub-rail is structurally invalid for these — the
#: real recovery rail is world-mode (maskrom/eMMC). ``CBE`` is the slot-less
#: S19-late/S21-class carrier; the older SD-equipped class is C76/C81/C83.
_SLOTLESS_A113D_VARIANTS = frozenset({"cbe"})


def _is_s19k_family_model(value: str) -> bool:
    """Recognize S19k labels only so the unproven path can be refused.

    A marketing string is not device identity or recovery-media authority.
    """
    normalized = "".join(ch for ch in (value or "").lower() if ch.isalnum())
    if normalized.startswith("antminer"):
        normalized = normalized[len("antminer"):]
    return "s19k" in normalized or normalized.startswith("19k")


def _s19k_context_requires_validated_aml_bundle(ctx: AmlogicUnlockContext) -> bool:
    """Whether either side of the proposed burn names the sealed S19k family."""
    return _is_s19k_family_model(ctx.miner_model) or _is_s19k_family_model(
        ctx.recovery_image_model
    )


def _is_slotless_a113d(ctx: AmlogicUnlockContext) -> bool:
    """True if this board has no microSD slot (route to world-mode, not SD)."""
    if not ctx.has_sd_slot:
        return True
    return (ctx.board_variant or "").strip().lower() in _SLOTLESS_A113D_VARIANTS


def _select_sub_rail(ctx: AmlogicUnlockContext) -> OtgSubRail:
    """Prefer the no-PC SD/OTG card-flash; use world-mode (maskrom/eMMC) when a
    packed burn-image part list was supplied OR the board is a slot-less A113D
    variant.

    RAIL FIX (ePIC-derived, 2026-06-02): the late/fused-generation A113D boards
    have NO microSD slot and SD is not in the A113 BootROM probe order, so the
    SD/OTG card-flash sub-rail is invalid for them — they must route to
    world-mode (maskrom/eMMC) even with no explicit burn-image parts. The older
    SD-equipped C76/C81/C83 class keeps the no-PC card-flash default.
    """
    if ctx.burn_image_parts:
        return OtgSubRail.AML_BURN_TOOL_WORLD_MODE
    if _is_slotless_a113d(ctx):
        return OtgSubRail.AML_BURN_TOOL_WORLD_MODE
    return OtgSubRail.SD_OTG_CARD_FLASH


# ---------------------------------------------------------------------------
# Command/config construction (pure strings — reviewable + testable, no I/O)
# ---------------------------------------------------------------------------


def build_aml_sdc_burn_ini(ctx: AmlogicUnlockContext) -> str:
    """Build the ``aml_sdc_burn.ini`` describing the world-mode burn image list.

    This is the config the Amlogic packer/burn tool reads to know which packed
    sub-images map to which partitions. We emit it as text only; packing the
    actual ``.img`` and driving the burn is past the LIVE EXECUTION BOUNDARY.
    """
    lines = ["[list]"]
    if not ctx.burn_image_parts:
        # Minimal, honest placeholder list keyed off the recovery image so the
        # ini is never silently empty; the real part map comes from the
        # operator-supplied pre-lock recovery image manifest.
        lines.append("# no explicit part map supplied — populate from the")
        lines.append("# pre-lock recovery image manifest before world-mode burn")
        if ctx.recovery_image_path:
            lines.append(f"image = {ctx.recovery_image_path}")
    else:
        for part_name, file_name in ctx.burn_image_parts:
            lines.append(f"{part_name} = {file_name}")
    return "\n".join(lines) + "\n"


def build_aml_burn_tool_argv(
    ctx: AmlogicUnlockContext, *, wipe: bool = False
) -> list[str]:
    """Construct the ``aml_burn_tool`` argv for the world-mode eMMC burn.

    Returned as an argv LIST (never a shell string) so a future live driver
    cannot accidentally inject. This does NOT execute anything.

    ``wipe`` maps to the tool's full-erase flag; default False keeps the
    operator opted-out of a destructive whole-eMMC wipe unless they ask.
    """
    if _s19k_context_requires_validated_aml_bundle(ctx):
        raise ValueError(
            "S19k Amlogic live burn is evidence-only: no exact validated A113D "
            "AML recovery bundle is admitted; Zynq sibling and encrypted "
            "factory-erasure packages are not burn-driver inputs"
        )
    if not ctx.recovery_image_path:
        raise ValueError(
            "world-mode burn requires ctx.recovery_image_path (a local "
            "pre-lock recovery .img); refusing to build an argv without it"
        )
    argv = ["aml_burn_tool", "-i", ctx.recovery_image_path]
    if wipe:
        argv += ["-w", "1"]   # wipe data+cache (full eMMC reset)
    else:
        argv += ["-w", "0"]
    argv += ["-b", ctx.board_variant or "unknown"]
    return argv


def render_aml_burn_tool_cmdline(ctx: AmlogicUnlockContext, *, wipe: bool = False) -> str:
    """Human-reviewable, properly-quoted rendering of the world-mode argv."""
    return " ".join(shlex.quote(a) for a in build_aml_burn_tool_argv(ctx, wipe=wipe))


# ---------------------------------------------------------------------------
# Plan builder (pure) — the operator-facing dry-run / confirmation surface
# ---------------------------------------------------------------------------


def plan_amlogic_otg_unlock(
    ctx: AmlogicUnlockContext, *, confirm: bool = False
) -> AmlogicUnlockPlan:
    """Build the OTG downgrade-unlock plan (default: dry-run / plan-only).

    ``confirm`` only flips the *confirmation_state* to acknowledged — it does
    NOT execute anything. There is no live driver behind this function; the
    plan stops at :data:`LIVE_EXECUTION_BOUNDARY`.
    """
    if _s19k_context_requires_validated_aml_bundle(ctx):
        return AmlogicUnlockPlan(
            ip=ctx.ip,
            verdict=OtgUnlockVerdict.EVIDENCE_GAP,
            sub_rail=None,
            proof_ladder_state=PROOF_EVIDENCE_GAP,
            confirmation_state="not_required",
            chains_into="",
            caveats=(
                "S19k live burn is not admitted: no exact model-bound A113D AML "
                "recovery bundle validator exists.",
                "The held S19k-named sd-recover-bmu archive is Zynq, not AML; "
                "cross-architecture media must be refused.",
                "The held AML-19k-Pro encrypted factory-SD package performs a "
                "vendor full erase and remains plan-only; it is not a pre-lock "
                "OTG burn-driver input.",
                "Persistent installation remains independently denied; an OTG "
                "observation must not chain into a retired generic writer.",
            ),
            detail=(
                "S19k A113D recovery-media architecture/identity is not proven "
                "for this driver: EVIDENCE_GAP, no device contact or write."
            ),
        )

    verdict = classify_otg_unlock(ctx)

    if verdict is OtgUnlockVerdict.NOT_LOCKED:
        return AmlogicUnlockPlan(
            ip=ctx.ip,
            verdict=verdict,
            sub_rail=None,
            proof_ladder_state=PROOF_PLAN_ONLY,
            confirmation_state="not_required",
            chains_into="",
            detail=(
                "Pre-lock Amlogic stock (firmware date < 2024-03-01): NOT locked. "
                "No OTG downgrade needed. Persistent installation remains a "
                "separate target-capability decision; this planner does not "
                "select a writer."
            ),
        )

    if verdict is OtgUnlockVerdict.BLOCKED_USB_FUSED:
        return AmlogicUnlockPlan(
            ip=ctx.ip,
            verdict=verdict,
            sub_rail=None,
            proof_ladder_state=PROOF_BLOCKED,
            confirmation_state="not_required",
            chains_into="control-board-swap (guided workflow)",
            caveats=(
                "Unit RUNNING Sept-2025+ Amlogic STOCK firmware disables the "
                "on-board microSD/OTG card-recovery flow. No software or OTG "
                "unlock exists for a board on that stock build — every vendor "
                "(ePIC, VNish, Altair, Luxor, D-Central) hits the same wall.",
                "Mechanism status: firmware-change evidence from vendors; "
                "eFuse/BootROM-permanent USB disable is the CONSERVATIVE "
                "assumption (technically real on A113X silicon per haxx.in) but "
                "requires board-specific bench proof. The decisive test is a JP1-closed "
                "maskrom enumeration on a bench unit (does VID 1b8e:c003 "
                "enumerate?). Either way the block is self-protecting — there is "
                "no non-USB software foothold on a Sept-2025+ stock board.",
                "ANTI-ROLLBACK RISK: a monotonic-counter eFuse (if Bitmain "
                "pairs one with this build) would reject even a correctly-"
                "delivered older signed image as too-old — an independent "
                "downgrade-killer that also defeats an offline eMMC reflash. Do "
                "NOT assume a future eMMC-reflash will succeed.",
                "Honest floor: control-board replacement (BCB100 / Zynq swap), "
                "or — only if a bench maskrom test proves firmware-only — an "
                "offline external-eMMC reflash with a genuine older SIGNED "
                "Bitmain image (destructive, skilled-labor, bench-gated on the "
                "fused generation).",
            ),
            detail=(
                "Unit running Sept-2025+ stock → on-board card-recovery disabled "
                "(mechanism requires bench proof: eFuse-permanent is the conservative "
                "assumption). BLOCKED (control-board swap, or bench-gated eMMC "
                "reflash only)."
            ),
        )

    if verdict is OtgUnlockVerdict.EVIDENCE_GAP:
        return AmlogicUnlockPlan(
            ip=ctx.ip,
            verdict=verdict,
            sub_rail=None,
            proof_ladder_state=PROOF_EVIDENCE_GAP,
            confirmation_state="not_required",
            caveats=(
                "Stock firmware date could not be resolved host-side. Classify "
                "the unit (read system_filesystem_version) before planning an "
                "OTG unlock — never assume a date.",
            ),
            detail="Unresolved firmware date → EVIDENCE_GAP (needs hardware fact).",
        )

    # --- UNLOCKABLE_OTG: build the real ordered plan ---
    sub_rail = _select_sub_rail(ctx)
    steps: list[UnlockPlanStep] = []

    steps.append(UnlockPlanStep(
        order=1,
        title="Stage the pre-lock recovery image (host, local)",
        detail=(
            "Provide a genuinely PRE-LOCK stock recovery image FOR THIS "
            "BOARD/MODEL. Two publicly-attested pre-lock windows are valid "
            "downgrade targets (ePIC microSD recovery guide): (a) PRE-Feb/Mar-"
            "2024 stock, OR (b) Jul-2024 .. Feb-2025 stock. Either drops the "
            "unit below the firmware-lock enforcement; a single Mar-2024 cutover "
            "would wrongly reject a valid Jul-2024..Feb-2025 image. "
            f"(supplied: {ctx.recovery_image_path or '<none — REQUIRED>'} "
            f"for model {ctx.recovery_image_model or '<unknown>'}). Cross-model "
            "images brick the board; the recovery model MUST match the target, "
            "and the image must be artifact-validated (genuine signed Bitmain "
            "build)."
        ),
        completion_signal=(
            "local image present + model match verified + firmware date in a "
            "valid pre-lock window (pre-Mar-2024 OR Jul-2024..Feb-2025)"
        ),
    ))

    if sub_rail is OtgSubRail.SD_OTG_CARD_FLASH:
        steps.append(UnlockPlanStep(
            order=2,
            title="Prepare FAT32 TF card + OTG reader",
            detail=(
                "Format a TF card FAT32, copy the DECOMPRESSED recovery files to "
                "the card root, insert it into a micro-USB OTG reader."
            ),
            completion_signal="card mounts FAT32 with recovery files at root",
        ))
        steps.append(UnlockPlanStep(
            order=3,
            title="OTG card-flash (DESTRUCTIVE — downgrades stock firmware)",
            detail=(
                "Power the miner OFF; connect the OTG reader to the front "
                "micro-USB port; power ON. The on-board recovery flow auto-"
                "applies the older image. Do NOT power off mid-flash."
            ),
            destructive=True,
            completion_signal=(
                "GREEN LED goes SOLID (~5 s after the recovery flow starts) — "
                "the documented completion signal. Then power off, remove OTG."
            ),
        ))
    else:  # AML_BURN_TOOL_WORLD_MODE
        steps.append(UnlockPlanStep(
            order=2,
            title="Pack the burn image + write aml_sdc_burn.ini (host, local)",
            detail=(
                "Pack the recovery .img (aml_image_v2_packer) using this "
                "aml_sdc_burn.ini part map:\n" + build_aml_sdc_burn_ini(ctx)
            ),
            completion_signal="packed .img + ini validated locally",
        ))
        steps.append(UnlockPlanStep(
            order=3,
            title="World-mode USB burn (DESTRUCTIVE — eMMC downgrade)",
            detail=(
                "Put the board in Amlogic USB update/world mode (OTG cable to "
                "host), then run (review first — this does NOT auto-run):\n  "
                + render_aml_burn_tool_cmdline(ctx)
                + "\nNOTE: the official Windows USB Burning Tool is the GUI "
                "equivalent; aml_burn_tool/pyamlboot is the CLI lane. A signed "
                "OLDER Bitmain image flashes fine — eFuse secure-boot does not "
                "block a genuine Bitmain recovery build."
            ),
            destructive=True,
            completion_signal="burn tool reports 100% + verify pass",
        ))

    steps.append(UnlockPlanStep(
        order=4,
        title="Verify the downgrade (LIVE step — separate, gathers real proof)",
        detail=(
            "Boot the unit and read system_filesystem_version: it MUST now be a "
            "PRE-LOCK date (pre-Mar-2024 OR Jul-2024..Feb-2025 — either window "
            "is below the lock enforcement). THEN confirm the unsigned-upgrade "
            "path is restored (stock web-UI accepts an unsigned upload / SSH "
            "reachable). 'OTG burn accepted' is NOT proof of unlock; the "
            "pre-lock date + unsigned-upload acceptance IS. NOTE: if the date "
            "did NOT drop, suspect an anti-rollback eFuse rejected the older "
            "image (independent downgrade-killer)."
        ),
        completion_signal="pre-lock fw date observed AND unsigned upload accepted",
    ))

    steps.append(UnlockPlanStep(
        order=5,
        title=f"Stop at the persistent-install boundary ({LIVE_EXECUTION_BOUNDARY})",
        detail=(
            "Record the downgrade evidence, then stop. Persistent installation "
            "requires a separately admitted exact-target package, backup, "
            "rollback, and recovery contract. This plan does not select or "
            "chain into a generic rootfs writer."
        ),
        completion_signal="downgrade evidence recorded; no install route selected",
    ))

    confirmation_state = (
        "acknowledged_yes" if confirm else "required"
    )
    proof_state = PROOF_DRY_RUN_READY if confirm else PROOF_CONFIRMATION_REQUIRED

    return AmlogicUnlockPlan(
        ip=ctx.ip,
        verdict=verdict,
        sub_rail=sub_rail,
        proof_ladder_state=proof_state,
        confirmation_state=confirmation_state,
        chains_into="",
        steps=tuple(steps),
        caveats=(
            "DESTRUCTIVE: this downgrades the stock firmware over USB-OTG. "
            "Take a NAND/eMMC + config backup first.",
            "Recovery image MUST match the exact board/model — cross-flash "
            "reliably bricks the A113D.",
            "Recovery image must be genuinely PRE-LOCK: pre-Mar-2024 OR "
            "Jul-2024..Feb-2025 stock (both are valid downgrade targets). A "
            "later/locked image would not restore the unsigned-upload path.",
            "ANTI-ROLLBACK RISK: if Bitmain paired the lock with a "
            "monotonic-counter eFuse, even a correct older signed image may be "
            "rejected as too-old — verify the downgrade actually took.",
            "No live driver exists behind this plan. Execution (the actual OTG "
            "burn) is a separate, operator-performed step.",
        ),
        detail=(
            f"Locked Amlogic ({ctx.board_variant or 'A113D'}, fw "
            f"{ctx.stock_fw_date}) — OTG downgrade-unlock via "
            f"{sub_rail.value}; persistent installation remains separate. "
            f"{'Acknowledged (dry-run ready).' if confirm else 'Confirmation required.'}"
        ),
    )


# ===========================================================================
# LIVE-BURN DRIVER (past the LIVE EXECUTION BOUNDARY)
# ===========================================================================
#
# Everything ABOVE this line is pure plan/string construction with
# ``device_contact="none"``. Everything BELOW actually drives the external
# Amlogic USB-burn tool against a board that the operator has physically put
# into USB-OTG / maskrom (world) mode. It runs ONLY when:
#
#   * the operator passed an explicit ``--yes`` / ``confirm=True`` AND
#   * the orchestration layer (``unlocks/amlogic_unlock.py``) has already
#     validated the recovery image (exact model + genuinely pre-lock) and the
#     lock-window verdict is UNLOCKABLE_OTG.
#
# A WRONG image BRICKS the A113D. The orchestration layer is the fail-closed
# guard; this driver additionally refuses to run with an empty/placeholder
# argv and never auto-confirms. The burn tool is LAZY/OPTIONAL: if pyamlboot /
# aml_burn_tool is not on PATH the driver degrades to a clear, actionable
# message instead of raising.
# ---------------------------------------------------------------------------


#: Marker substrings the Amlogic burn tools print when a device is present in
#: maskrom / USB-update (world) mode. We match case-insensitively. ``pyamlboot``
#: prints the chip ROM id ("GX..."/"Amlogic"); ``aml_burn_tool`` / the reference
#: ``update`` binary print the bulk device path.
_MASKROM_MARKERS: tuple[str, ...] = (
    "maskrom",
    "world mode",
    "world-mode",
    "amlogic",
    "gx-chip",
    "romstage",
    "bulkcmd",
    "usb device",
    "1b8e:",        # Amlogic USB vendor id
)

#: A burn-tool exit code of 0 plus a success marker in stdout is required; a
#: timeout / non-zero exit / missing marker is NOT success (fail-closed).
_BURN_SUCCESS_MARKERS: tuple[str, ...] = (
    "100%",
    "success",
    "burn finish",
    "burning success",
    "verify pass",
    "verify ok",
    "transfer complete",
)

#: Hard ceiling on how long we let the burn subprocess run before we treat it
#: as a failed/hung burn (a multi-hundred-MB eMMC write can legitimately take
#: several minutes; 20 min is generous and bounded).
DEFAULT_BURN_TIMEOUT_S = 20 * 60

#: Bounded wait for a maskrom/world-mode probe.
DEFAULT_PROBE_TIMEOUT_S = 30


class BurnDriveCode(str, Enum):
    """Outcome class of a live OTG burn drive."""

    #: Burn tool ran, exited 0, and printed a success marker.
    BURN_OK = "burn_ok"
    #: Tool not installed on the operator host (lazy/optional degrade).
    TOOL_UNAVAILABLE = "tool_unavailable"
    #: No board found in maskrom / USB-update (world) mode.
    DEVICE_NOT_IN_MASKROM = "device_not_in_maskrom"
    #: Refused before running (empty argv, missing image, not confirmed, ...).
    REFUSED_PRECONDITION = "refused_precondition"
    #: Tool ran but exited non-zero or printed no success marker.
    BURN_FAILED = "burn_failed"
    #: Tool hung past the timeout — unknown, NOT success (fail-closed).
    BURN_TIMEOUT = "burn_timeout"
    #: Subprocess could not be launched (OSError, etc.).
    LAUNCH_ERROR = "launch_error"


@dataclass(frozen=True)
class MaskromProbeResult:
    """Result of probing the host for a board in maskrom / world mode."""

    in_maskrom: bool
    detail: str = ""
    raw_output: str = ""

    def to_dict(self) -> dict:
        return {
            "in_maskrom": self.in_maskrom,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class BurnDriveResult:
    """Outcome of a live OTG burn drive (or its refusal/degrade)."""

    code: BurnDriveCode
    success: bool
    argv: tuple[str, ...] = ()
    returncode: Optional[int] = None
    stdout_tail: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "code": self.code.value,
            "success": self.success,
            # Rendered (quoted) for review; never re-parsed as a shell string.
            "argv": list(self.argv),
            "returncode": self.returncode,
            "stdout_tail": self.stdout_tail,
            "detail": self.detail,
        }


#: A subprocess runner seam so tests NEVER spawn a real process. Signature
#: mirrors the bits of ``subprocess.run`` we use; returns (rc, stdout+stderr).
SubprocessRunner = Callable[[Sequence[str], float], "tuple[int, str]"]


def _default_runner(argv: Sequence[str], timeout_s: float) -> "tuple[int, str]":
    """Real subprocess runner (only reached on the live path, never in tests).

    Merges stderr into stdout, returns (returncode, combined_text). Raises
    ``subprocess.TimeoutExpired`` on timeout and ``OSError`` if it can't launch
    — the caller maps both to fail-closed result codes.
    """
    proc = subprocess.run(  # noqa: S603 - argv list, never shell=True
        list(argv),
        capture_output=True,
        text=True,
        timeout=timeout_s,
    )
    combined = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, combined


def _tail(text: str, *, lines: int = 12) -> str:
    parts = (text or "").strip().splitlines()
    return "\n".join(parts[-lines:])


def probe_maskrom_mode(
    tool_name: str,
    *,
    runner: Optional[SubprocessRunner] = None,
    timeout_s: float = DEFAULT_PROBE_TIMEOUT_S,
) -> MaskromProbeResult:
    """Probe whether a board is in maskrom / USB-update (world) mode.

    Uses the burn tool's own identify/list lane:
      * ``pyamlboot`` / ``boot.py`` → ``--help`` is useless; we run the tool's
        identify path by listing the bulk device. We invoke the tool with a
        benign identify argument and scan its output for a maskrom marker.

    Pure-ish + injectable: ``runner`` defaults to the real subprocess runner
    but tests pass a fake. Never raises; a launch error / timeout / no-marker
    all resolve to ``in_maskrom=False`` (fail-closed — we never assume a device
    is present).
    """
    run = runner if runner is not None else _default_runner
    # A read-only identify invocation per tool. ``--help`` is the safest
    # universal probe that still prints device presence on most builds; the
    # community tools echo the discovered bulk device on their identify path.
    if tool_name in ("pyamlboot", "boot.py"):
        argv = [tool_name, "--list"]
    elif tool_name == "update":
        argv = [tool_name, "identify", "7"]
    else:  # aml_burn_tool / aml-burn-tool
        argv = [tool_name, "--list"]
    try:
        rc, out = run(argv, timeout_s)
    except Exception as exc:  # TimeoutExpired, OSError, ...
        return MaskromProbeResult(
            in_maskrom=False,
            detail=f"maskrom probe failed ({type(exc).__name__}): no device assumed",
        )
    low = out.lower()
    hit = any(m in low for m in _MASKROM_MARKERS)
    return MaskromProbeResult(
        in_maskrom=hit,
        detail=(
            "board detected in maskrom / USB-update (world) mode"
            if hit
            else "no maskrom / world-mode device on the USB bus (probe found no marker)"
        ),
        raw_output=_tail(out),
    )


def drive_otg_burn(
    argv: Sequence[str],
    *,
    confirm: bool,
    tool_available: bool,
    in_maskrom: bool,
    runner: Optional[SubprocessRunner] = None,
    timeout_s: float = DEFAULT_BURN_TIMEOUT_S,
) -> BurnDriveResult:
    """Drive the real Amlogic USB-OTG burn — the LIVE EXECUTION step.

    Fail-closed preconditions (checked BEFORE any subprocess launch):
      * ``confirm`` MUST be True (operator ``--yes``) — never auto-fire.
      * ``tool_available`` MUST be True — else degrade (no exception).
      * ``in_maskrom`` MUST be True — never burn a board not in world mode.
      * ``argv`` MUST be non-empty and name a real tool + image (the caller
        builds it via :func:`build_aml_burn_tool_argv`, which already refuses
        an empty image path).

    A WRONG image bricks the A113D; this driver is the LAST gate and assumes
    the orchestration layer already validated model + pre-lock date. It maps a
    timeout / non-zero exit / missing success marker to fail-closed result
    codes and NEVER reports success on ambiguous output.
    """
    argv_t = tuple(str(a) for a in argv)

    if not confirm:
        return BurnDriveResult(
            code=BurnDriveCode.REFUSED_PRECONDITION,
            success=False,
            argv=argv_t,
            detail="refused: operator confirmation (--yes) not given; never auto-fire a burn",
        )
    if not argv_t or len(argv_t) < 2:
        return BurnDriveResult(
            code=BurnDriveCode.REFUSED_PRECONDITION,
            success=False,
            argv=argv_t,
            detail="refused: missing burn argv (no verified image to write)",
        )
    if not tool_available:
        return BurnDriveResult(
            code=BurnDriveCode.TOOL_UNAVAILABLE,
            success=False,
            argv=argv_t,
            detail=(
                "Amlogic burn tool (aml_burn_tool / pyamlboot) is not installed "
                "on this host. Install it (pip install pyamlboot, or build "
                "aml_burn_tool) and re-run; the SD/OTG card-flash sub-rail needs "
                "no host tool if you prefer the no-PC lane."
            ),
        )
    if not in_maskrom:
        return BurnDriveResult(
            code=BurnDriveCode.DEVICE_NOT_IN_MASKROM,
            success=False,
            argv=argv_t,
            detail=(
                "refused: no board in maskrom / USB-update (world) mode. Put the "
                "A113D into world mode (hold the front USB/maskrom button while "
                "applying power, OTG cable to host) and re-run."
            ),
        )

    run = runner if runner is not None else _default_runner
    try:
        rc, out = run(argv_t, timeout_s)
    except subprocess.TimeoutExpired:
        return BurnDriveResult(
            code=BurnDriveCode.BURN_TIMEOUT,
            success=False,
            argv=argv_t,
            stdout_tail="",
            detail=(
                f"burn tool exceeded {timeout_s:.0f}s and was treated as hung — "
                "UNKNOWN, not success. Re-probe the board state before retrying."
            ),
        )
    except OSError as exc:
        return BurnDriveResult(
            code=BurnDriveCode.LAUNCH_ERROR,
            success=False,
            argv=argv_t,
            detail=f"could not launch burn tool: {exc}",
        )

    low = out.lower()
    has_marker = any(m in low for m in _BURN_SUCCESS_MARKERS)
    if rc == 0 and has_marker:
        return BurnDriveResult(
            code=BurnDriveCode.BURN_OK,
            success=True,
            argv=argv_t,
            returncode=rc,
            stdout_tail=_tail(out),
            detail="burn tool exited 0 with a success marker (image written + verified)",
        )
    return BurnDriveResult(
        code=BurnDriveCode.BURN_FAILED,
        success=False,
        argv=argv_t,
        returncode=rc,
        stdout_tail=_tail(out),
        detail=(
            f"burn tool exited {rc}"
            + ("" if has_marker else " with NO success marker")
            + " — NOT a confirmed write (fail-closed)."
        ),
    )


__all__ = [
    "AMLOGIC_LOCK_START",
    "AMLOGIC_USB_BLOCK_START",
    "PRE_LOCK_RECOVERY_WINDOWS",
    "recovery_date_is_pre_lock",
    "OtgUnlockVerdict",
    "OtgSubRail",
    "AmlogicUnlockContext",
    "UnlockPlanStep",
    "AmlogicUnlockPlan",
    "classify_otg_unlock",
    "build_aml_sdc_burn_ini",
    "build_aml_burn_tool_argv",
    "render_aml_burn_tool_cmdline",
    "plan_amlogic_otg_unlock",
    # live-burn driver (past the LIVE EXECUTION BOUNDARY)
    "DEFAULT_BURN_TIMEOUT_S",
    "DEFAULT_PROBE_TIMEOUT_S",
    "BurnDriveCode",
    "MaskromProbeResult",
    "BurnDriveResult",
    "SubprocessRunner",
    "probe_maskrom_mode",
    "drive_otg_burn",
]
