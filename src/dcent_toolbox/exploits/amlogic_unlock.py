# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Orchestrates the Amlogic USB-OTG downgrade-unlock flow for March-2024+
firmware-locked Bitmain A113D boards. Planning is the default path; the same
module also exposes the operator-gated live-burn executor used by
``dcent amlogic-unlock --yes --live-burn``.

Applicable hardware: S19j Pro / S19k Pro / S21 with an A113D control board
on stock firmware at or after the March-2024 lock cutover. The orchestration
pipeline is:

  1. Confirm the board fingerprints as a LOCKED Amlogic unit (refuse otherwise).
  2. Detect whether ``aml_burn_tool`` (the cross-platform CLI lane / pyamlboot)
     is available on the operator host.
  3. Validate the pre-lock eMMC image artifact (exists, non-empty, plausible
     Amlogic ``aml_image_v2`` ``.img`` magic, optional declared SHA256).
  4. Build the world-mode burn sequence (``aml_sdc_burn.ini`` + ``aml_burn_tool``
     argv) and the SD/OTG card-flash plan, delegating the verdict/step logic to
     :mod:`dcent_toolbox.locked_install.amlogic_otg_unlock` (single source of
     truth for the lock-window classification).
  5. Compute the proof-ladder envelope. Planning caps at ``dry_run_ready`` or
     a confirmation gate. The live-burn executor crosses the LIVE EXECUTION
     BOUNDARY only when explicitly confirmed, and ``unlock_verified`` requires
     the post-burn unsigned-upload probe.

------------------------------------------------------------------------------
WHY THIS IS A *RAIL SHIFT*, NOT AN RSA DEFEAT
------------------------------------------------------------------------------
The Gen-3 compiled ``FileParser`` + signed U-Boot on a locked Amlogic unit is
not patchable from a CGI overwrite (binary-confirmed RE; the private key is not
leaked). We do NOT forge a signature. We flash a GENUINE OLDER Bitmain stock
recovery image (publicly: an older S19k-Pro build on the unlock kit's USB
stick) whose firmware DATE is below the lock cutover. eFuse secure-boot is
satisfied because the image is Bitmain's own signed build. Once the unit boots
that pre-lock stock build, the firmware lock is no longer enforced → its web-UI
again accepts an unsigned/third-party upgrade and SSH is restorable → then we
chain into the existing ``AMLOGIC_ROOTFS_WINDOW`` writer to land DCENT_OS.

------------------------------------------------------------------------------
HONESTY CONTRACT (load-bearing — mirrors the rest of the toolbox)
------------------------------------------------------------------------------
* DESTRUCTIVE. Defaults to plan/dry-run; execution requires an explicit
  operator ``confirm=True`` / ``--yes`` at the CLI layer.
* Proof-ladder vocabulary verbatim (``dry_run_ready`` / ``confirmation_required``
  / ``evidence_gap`` / ``blocked`` / ``plan_only``). "OTG burn accepted" is NOT
  "unlocked"; the pre-lock firmware DATE + unsigned-upload acceptance observed
  on a LIVE boot is the real proof, and that is gathered by a separate live
  step that has not landed.
* Nothing here opens a USB handle, runs ``aml_burn_tool``, or contacts the
  miner. The functions BUILD + VALIDATE the plan and stop at
  :data:`LIVE_EXECUTION_BOUNDARY`. ``device_contact`` stays ``"none"``.

D-Central Technologies, 2026 — Wave-3 locked-install (marquee differentiator).
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import Optional

from dcent_toolbox.locked_install import (
    LIVE_EXECUTION_BOUNDARY,
    PROOF_BLOCKED,
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_DEVICE_ONLINE_AFTER_UPLOAD,
    PROOF_DRY_RUN_READY,
    PROOF_EVIDENCE_GAP,
    PROOF_PLAN_ONLY,
)
from dcent_toolbox.locked_install.amlogic_otg_unlock import (
    AMLOGIC_LOCK_START,
    AMLOGIC_USB_BLOCK_START,
    DEFAULT_BURN_TIMEOUT_S,
    AmlogicUnlockContext,
    AmlogicUnlockPlan,
    BurnDriveCode,
    BurnDriveResult,
    MaskromProbeResult,
    OtgSubRail,
    OtgUnlockVerdict,
    SubprocessRunner,
    build_aml_burn_tool_argv,
    build_aml_sdc_burn_ini,
    classify_otg_unlock,
    drive_otg_burn,
    plan_amlogic_otg_unlock,
    probe_maskrom_mode,
    render_aml_burn_tool_cmdline,
)

# ---------------------------------------------------------------------------
# Tool-availability detection (operator host, no device contact)
# ---------------------------------------------------------------------------

#: Candidate executables for the cross-platform Amlogic USB burn lane, in
#: preference order. ``aml_burn_tool`` is the community CLI; ``pyamlboot`` and
#: ``aml-burn-tool`` are common alternate spellings; ``update`` is the name of
#: Amlogic's reference USB protocol binary shipped with some SDKs.
AML_BURN_TOOL_CANDIDATES: tuple[str, ...] = (
    "aml_burn_tool",
    "aml-burn-tool",
    "pyamlboot",
    "boot.py",        # pyamlboot's bootloader script entrypoint
    "update",         # Amlogic reference USB update binary
)


@dataclass(frozen=True)
class BurnToolAvailability:
    """Result of probing the operator host for an Amlogic burn tool."""

    available: bool
    tool_name: str = ""
    resolved_path: str = ""
    candidates_checked: tuple[str, ...] = ()
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "available": self.available,
            "tool_name": self.tool_name,
            "resolved_path": self.resolved_path,
            "candidates_checked": list(self.candidates_checked),
            "note": self.note,
        }


def detect_aml_burn_tool(
    *,
    candidates: tuple[str, ...] = AML_BURN_TOOL_CANDIDATES,
    which: Callable[[str], Optional[str]] | None = None,
) -> BurnToolAvailability:
    """Probe the operator host PATH for an Amlogic world-mode burn tool.

    Pure-ish + injectable: ``which`` defaults to :func:`shutil.which` but a
    test can pass a fake resolver. Never raises, never contacts a device.
    """
    resolver = which if which is not None else shutil.which
    for name in candidates:
        try:
            path = resolver(name)
        except Exception:  # pragma: no cover - defensive
            path = None
        if path:
            return BurnToolAvailability(
                available=True,
                tool_name=name,
                resolved_path=path,
                candidates_checked=candidates,
                note=f"found {name} at {path}",
            )
    return BurnToolAvailability(
        available=False,
        candidates_checked=candidates,
        note=(
            "no Amlogic USB-burn tool on PATH. The world-mode (eMMC) sub-rail "
            "needs aml_burn_tool / pyamlboot (or the Windows USB Burning Tool "
            "GUI). The no-PC SD/OTG card-flash sub-rail does not need it."
        ),
    )


# ---------------------------------------------------------------------------
# eMMC image artifact validation (local file, no device contact)
# ---------------------------------------------------------------------------

#: Amlogic ``aml_image_v2`` container magic. The packed ``.img`` the USB
#: Burning Tool / aml_burn_tool consume begins with this 8-byte signature
#: (little-endian 0x27b51956 followed by a 0x02 version word in the public
#: image format). We match the leading 4 bytes conservatively.
AML_IMAGE_V2_MAGIC = bytes([0x56, 0x19, 0xB5, 0x27])

#: A pre-lock recovery image is multi-hundred-MB; anything tiny is wrong.
MIN_PLAUSIBLE_IMAGE_BYTES = 8 * 1024 * 1024  # 8 MiB floor (very conservative)


class ImageValidationCode(str, Enum):
    """Why an eMMC image artifact passed or failed local validation."""

    OK = "ok"
    MISSING = "missing"
    NOT_A_FILE = "not_a_file"
    EMPTY = "empty"
    TOO_SMALL = "too_small"
    BAD_MAGIC = "bad_magic"
    SHA256_REQUIRED = "sha256_required"
    SHA256_MISMATCH = "sha256_mismatch"
    UNREADABLE = "unreadable"


@dataclass(frozen=True)
class ImageValidationResult:
    """Outcome of validating a pre-lock eMMC recovery image on disk."""

    path: str
    valid: bool
    code: ImageValidationCode
    size_bytes: int = 0
    magic_ok: bool = False
    sha256: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "valid": self.valid,
            "code": self.code.value,
            "size_bytes": self.size_bytes,
            "magic_ok": self.magic_ok,
            "sha256": self.sha256,
            "detail": self.detail,
        }


def _sha256_of_file(path: str, *, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def validate_emmc_image(
    path: str,
    *,
    expected_sha256: str | None = None,
    require_magic: bool = True,
    min_bytes: int = MIN_PLAUSIBLE_IMAGE_BYTES,
) -> ImageValidationResult:
    """Validate the pre-lock eMMC image artifact LOCALLY (no device contact).

    Conservative + fail-closed: an artifact we cannot confidently accept is
    reported invalid with a specific :class:`ImageValidationCode`. ``magic``
    checking can be relaxed (``require_magic=False``) for raw/decompressed
    card-flash payloads that are not the packed ``aml_image_v2`` container,
    but that mode must be pinned with an expected SHA256 digest.
    """
    if not path:
        return ImageValidationResult(
            path="", valid=False, code=ImageValidationCode.MISSING,
            detail="no image path supplied",
        )
    if not os.path.exists(path):
        return ImageValidationResult(
            path=path, valid=False, code=ImageValidationCode.MISSING,
            detail=f"image not found: {path}",
        )
    if not os.path.isfile(path):
        return ImageValidationResult(
            path=path, valid=False, code=ImageValidationCode.NOT_A_FILE,
            detail=f"not a regular file: {path}",
        )

    try:
        size = os.path.getsize(path)
    except OSError as e:
        return ImageValidationResult(
            path=path, valid=False, code=ImageValidationCode.UNREADABLE,
            detail=f"cannot stat image: {e}",
        )

    if size == 0:
        return ImageValidationResult(
            path=path, valid=False, code=ImageValidationCode.EMPTY,
            size_bytes=0, detail="image is empty (0 bytes)",
        )
    if size < min_bytes:
        return ImageValidationResult(
            path=path, valid=False, code=ImageValidationCode.TOO_SMALL,
            size_bytes=size,
            detail=(
                f"image is {size} bytes; a real pre-lock recovery image is "
                f">= {min_bytes} bytes. Refusing a suspiciously tiny artifact."
            ),
        )

    try:
        with open(path, "rb") as fh:
            head = fh.read(len(AML_IMAGE_V2_MAGIC))
    except OSError as e:
        return ImageValidationResult(
            path=path, valid=False, code=ImageValidationCode.UNREADABLE,
            size_bytes=size, detail=f"cannot read image header: {e}",
        )

    magic_ok = head == AML_IMAGE_V2_MAGIC
    if require_magic and not magic_ok:
        return ImageValidationResult(
            path=path, valid=False, code=ImageValidationCode.BAD_MAGIC,
            size_bytes=size, magic_ok=False,
            detail=(
                "image does not start with the aml_image_v2 magic "
                f"{AML_IMAGE_V2_MAGIC.hex()}. If this is a raw/decompressed "
                "card-flash payload (not a packed .img), re-validate with "
                "require_magic=False."
            ),
        )
    if not require_magic and not expected_sha256:
        return ImageValidationResult(
            path=path,
            valid=False,
            code=ImageValidationCode.SHA256_REQUIRED,
            size_bytes=size,
            magic_ok=magic_ok,
            detail=(
                "relaxed image-magic mode requires --expected-sha256. "
                "Refusing to accept a raw/decompressed recovery payload "
                "without a pinned digest."
            ),
        )

    digest = ""
    if expected_sha256:
        try:
            digest = _sha256_of_file(path)
        except OSError as e:
            return ImageValidationResult(
                path=path, valid=False, code=ImageValidationCode.UNREADABLE,
                size_bytes=size, magic_ok=magic_ok,
                detail=f"cannot hash image: {e}",
            )
        if digest.lower() != expected_sha256.strip().lower():
            return ImageValidationResult(
                path=path, valid=False,
                code=ImageValidationCode.SHA256_MISMATCH,
                size_bytes=size, magic_ok=magic_ok, sha256=digest,
                detail=(
                    f"sha256 mismatch: expected {expected_sha256}, "
                    f"computed {digest}"
                ),
            )

    return ImageValidationResult(
        path=path, valid=True, code=ImageValidationCode.OK,
        size_bytes=size, magic_ok=magic_ok, sha256=digest,
        detail=(
            f"image OK ({size} bytes"
            + (", aml_image_v2 magic verified" if magic_ok else "")
            + (", sha256 verified" if expected_sha256 else "")
            + ")"
        ),
    )


# ---------------------------------------------------------------------------
# "Is this board a LOCKED Amlogic unit?" gate
# ---------------------------------------------------------------------------

#: Firmware labels that indicate the unit is still on a STOCK Bitmain image —
#: the only state from which the OTG downgrade-unlock makes sense (a unit
#: already on BraiinsOS/VNish/LuxOS/DCENT_OS has already been opened).
_STOCK_FIRMWARE_LABELS = frozenset({"stock", "stock_bitmain", ""})


@dataclass(frozen=True)
class LockedAmlogicGate:
    """Verdict of whether a fingerprinted unit is an OTG-unlockable target."""

    is_locked_amlogic: bool
    reason: str
    board_type: str = ""
    firmware: str = ""
    refusal_code: str = ""  # set when is_locked_amlogic is False

    def to_dict(self) -> dict:
        return {
            "is_locked_amlogic": self.is_locked_amlogic,
            "reason": self.reason,
            "board_type": self.board_type,
            "firmware": self.firmware,
            "refusal_code": self.refusal_code,
        }


def is_locked_amlogic(
    *,
    board_type: str,
    firmware: str = "stock",
    stock_fw_date: date | None = None,
    require_stock_firmware: bool = True,
) -> LockedAmlogicGate:
    """Decide if a unit is a locked-Amlogic OTG-unlock target.

    ``board_type`` is the lowercase board-class string from the fingerprinter
    (e.g. ``"amlogic"`` from :class:`BoardType`). ``stock_fw_date`` is the
    parsed ``system_filesystem_version`` date.

    Refuses (``is_locked_amlogic=False``) when:
      * the board is not Amlogic (``not_amlogic``),
      * the unit is not on stock firmware (``not_stock_firmware``) — already
        opened; use the normal rootfs-window route, not an OTG unlock,
      * the stock firmware date is PRE-lock (``not_locked`` — no unlock needed).

    Note: an UNKNOWN/missing date on an Amlogic stock unit is NOT a refusal
    here — it is a legitimate target whose lock-window classification resolves
    to ``EVIDENCE_GAP`` downstream (never an optimistic "unlockable").
    """
    bt = (board_type or "").strip().lower()
    fw = (firmware or "").strip().lower()

    if bt != "amlogic":
        return LockedAmlogicGate(
            is_locked_amlogic=False,
            reason=(
                f"board fingerprints as '{bt or 'unknown'}', not Amlogic. The "
                "OTG downgrade-unlock applies only to A113D Amlogic control "
                "boards (C76/C81/C83/CBE)."
            ),
            board_type=bt, firmware=fw, refusal_code="not_amlogic",
        )

    if require_stock_firmware and fw not in _STOCK_FIRMWARE_LABELS:
        return LockedAmlogicGate(
            is_locked_amlogic=False,
            reason=(
                f"unit is on '{fw}' firmware, not stock Bitmain. It has "
                "already been opened — use the existing install route, not an "
                "OTG downgrade-unlock."
            ),
            board_type=bt, firmware=fw, refusal_code="not_stock_firmware",
        )

    if stock_fw_date is not None and stock_fw_date < AMLOGIC_LOCK_START:
        return LockedAmlogicGate(
            is_locked_amlogic=False,
            reason=(
                f"stock firmware date {stock_fw_date} is before the "
                f"{AMLOGIC_LOCK_START} lock cutover — this unit is NOT locked. "
                "No OTG downgrade needed; route to the unsigned web-UI / "
                "rootfs-window rail directly."
            ),
            board_type=bt, firmware=fw, refusal_code="not_locked",
        )

    return LockedAmlogicGate(
        is_locked_amlogic=True,
        reason=(
            "Amlogic A113D control board on stock firmware at/after the "
            f"{AMLOGIC_LOCK_START} lock cutover — an OTG downgrade-unlock "
            "target (subject to the Sept-2025 USB-block window check)."
        ),
        board_type=bt, firmware=fw,
    )


# ---------------------------------------------------------------------------
# Top-level orchestration envelope
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AmlogicUnlockOrchestration:
    """The full operator-facing orchestration result.

    Composes the lock gate + tool availability + image validation + the
    underlying OTG plan into one proof-ladder-aware envelope. ``device_contact``
    is always ``"none"`` — this never touches the wire.
    """

    ip: str
    proof_ladder_state: str
    confirmation_state: str
    device_contact: str = "none"
    gate: Optional[LockedAmlogicGate] = None
    tool: Optional[BurnToolAvailability] = None
    image: Optional[ImageValidationResult] = None
    plan: Optional[AmlogicUnlockPlan] = None
    #: The context the plan was built from — carried so the live-execute path
    #: can rebuild the burn argv without re-deriving it. Never serialized.
    plan_ctx: Optional[AmlogicUnlockContext] = None
    blockers: tuple[str, ...] = ()
    detail: str = ""
    #: Model identity facts carried so validate_pre_burn() (the LAST gate) can
    #: independently fail-closed on model match — a model-unverified eMMC burn
    #: reliably hard-bricks the A113D (HIGH-1, 2026-06-02 review).
    miner_model: str = ""
    recovery_image_model: str = ""

    @property
    def ready_to_execute(self) -> bool:
        """True only when an operator-confirmed plan has no hard blockers.

        Even when True this is ``dry_run_ready`` — the live USB burn is still
        a separate operator step past :data:`LIVE_EXECUTION_BOUNDARY`.
        """
        return (
            self.proof_ladder_state == PROOF_DRY_RUN_READY
            and not self.blockers
        )

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "proof_ladder_state": self.proof_ladder_state,
            "confirmation_state": self.confirmation_state,
            "device_contact": self.device_contact,
            "live_execution_boundary": LIVE_EXECUTION_BOUNDARY,
            "ready_to_execute": self.ready_to_execute,
            "gate": self.gate.to_dict() if self.gate else None,
            "tool": self.tool.to_dict() if self.tool else None,
            "image": self.image.to_dict() if self.image else None,
            "plan": self.plan.to_dict() if self.plan else None,
            "blockers": list(self.blockers),
            "detail": self.detail,
        }


def orchestrate_amlogic_unlock(
    *,
    ip: str,
    board_type: str,
    firmware: str = "stock",
    board_variant: str = "",
    miner_model: str = "",
    stock_fw_date: date | None = None,
    micro_usb_present: bool = True,
    recovery_image_path: str = "",
    recovery_image_model: str = "",
    expected_image_sha256: str | None = None,
    burn_image_parts: tuple[tuple[str, str], ...] = (),
    confirm: bool = False,
    tool_availability: BurnToolAvailability | None = None,
    require_image_magic: bool = True,
) -> AmlogicUnlockOrchestration:
    """Build the end-to-end OTG downgrade-unlock orchestration (no I/O on the
    wire; validates the local image artifact + host tool only).

    Pipeline:
      1. Lock gate — refuse non-Amlogic / non-stock / pre-lock units.
      2. Underlying OTG plan (lock-window verdict + ordered steps).
      3. Tool availability (only material for the world-mode sub-rail).
      4. eMMC image validation (only when an image path is supplied).
      5. Proof-ladder roll-up: blockers downgrade the state; ``confirm`` only
         flips to ``dry_run_ready`` (never "executed").
    """
    gate = is_locked_amlogic(
        board_type=board_type,
        firmware=firmware,
        stock_fw_date=stock_fw_date,
    )
    if not gate.is_locked_amlogic:
        # Fingerprint refusal — the command MUST NOT proceed. ``not_locked``
        # is informational (route elsewhere); the others are hard refusals.
        state = (
            PROOF_PLAN_ONLY if gate.refusal_code == "not_locked"
            else PROOF_BLOCKED
        )
        return AmlogicUnlockOrchestration(
            ip=ip,
            proof_ladder_state=state,
            confirmation_state="not_required",
            gate=gate,
            blockers=(gate.reason,) if state == PROOF_BLOCKED else (),
            detail=gate.reason,
        )

    ctx = AmlogicUnlockContext(
        ip=ip,
        board_variant=board_variant,
        miner_model=miner_model,
        stock_fw_date=stock_fw_date,
        micro_usb_present=micro_usb_present,
        recovery_image_path=recovery_image_path,
        recovery_image_model=recovery_image_model,
        burn_image_parts=burn_image_parts,
    )
    plan = plan_amlogic_otg_unlock(ctx, confirm=confirm)

    # Non-actionable verdicts pass straight through (plan carries the reason).
    if plan.verdict in (
        OtgUnlockVerdict.BLOCKED_USB_FUSED,
        OtgUnlockVerdict.EVIDENCE_GAP,
        OtgUnlockVerdict.NOT_LOCKED,
    ):
        return AmlogicUnlockOrchestration(
            ip=ip,
            proof_ladder_state=plan.proof_ladder_state,
            confirmation_state=plan.confirmation_state,
            gate=gate,
            plan=plan,
            blockers=plan.caveats if plan.verdict
            is OtgUnlockVerdict.BLOCKED_USB_FUSED else (),
            detail=plan.detail,
        )

    # --- UNLOCKABLE_OTG: validate the operator's toolchain + artifact ---
    blockers: list[str] = []

    tool = tool_availability or detect_aml_burn_tool()
    image_result: Optional[ImageValidationResult] = None

    if recovery_image_path:
        image_result = validate_emmc_image(
            recovery_image_path,
            expected_sha256=expected_image_sha256,
            require_magic=require_image_magic,
        )
        if not image_result.valid:
            blockers.append(
                f"pre-lock recovery image invalid ({image_result.code.value}): "
                f"{image_result.detail}"
            )
    else:
        blockers.append(
            "no pre-lock recovery image supplied — provide a genuine "
            "pre-March-2024 Bitmain stock recovery .img FOR THIS MODEL "
            "(recovery_image_path)."
        )

    # Model-match check (cross-model OR model-UNKNOWN images brick the A113D).
    # HIGH-1 (2026-06-02 review) fix: an UNKNOWN model is a HARD blocker, not a
    # silent skip — a model-unverified eMMC/OTG burn is the single most reliable
    # A113D hard-brick (control-board replacement only). On a locked no-SSH unit
    # the SSH fingerprint returns '' so the operator MUST supply --model +
    # --recovery-model; if either is missing we refuse rather than fail open.
    if recovery_image_path:
        _rim = (recovery_image_model or "").strip().lower()
        _tm = (miner_model or "").strip().lower()
        if not _rim or not _tm:
            blockers.append(
                "model identity UNKNOWN (target model "
                f"'{miner_model or '<unknown>'}', recovery image model "
                f"'{recovery_image_model or '<unknown>'}'). A model-unverified "
                "eMMC/OTG burn reliably bricks the A113D — supply --model AND "
                "--recovery-model (they must match)."
            )
        elif _rim != _tm:
            blockers.append(
                f"recovery image model '{recovery_image_model}' != target "
                f"model '{miner_model}'. Cross-model images reliably brick the "
                "A113D — refusing the mismatch."
            )

    # Tool availability only blocks the world-mode (eMMC) sub-rail; the
    # SD/OTG card-flash sub-rail needs no host tool.
    if plan.sub_rail is OtgSubRail.AML_BURN_TOOL_WORLD_MODE and not tool.available:
        blockers.append(
            "world-mode eMMC burn selected but no aml_burn_tool / pyamlboot on "
            "PATH. Install the Amlogic burn tool, or supply no burn_image_parts "
            "to use the no-PC SD/OTG card-flash sub-rail instead."
        )

    blockers_t = tuple(blockers)

    # Proof-ladder roll-up. The plan's own state is the floor; blockers pin us
    # to confirmation_required even after a confirm, because we have no valid
    # artifact/tool to act on. We NEVER emit a success/"unlocked" state.
    if blockers_t:
        proof_state = PROOF_CONFIRMATION_REQUIRED
        confirmation_state = "required"
    else:
        proof_state = plan.proof_ladder_state
        confirmation_state = plan.confirmation_state

    detail = plan.detail
    if blockers_t:
        detail = (
            f"{plan.detail} BLOCKED by {len(blockers_t)} unmet "
            "precondition(s); see blockers."
        )

    return AmlogicUnlockOrchestration(
        ip=ip,
        proof_ladder_state=proof_state,
        confirmation_state=confirmation_state,
        gate=gate,
        tool=tool,
        image=image_result,
        plan=plan,
        plan_ctx=ctx,
        blockers=blockers_t,
        detail=detail,
        miner_model=miner_model or "",
        recovery_image_model=recovery_image_model or "",
    )


# ===========================================================================
# STRICT PRE-BURN VALIDATION (fail-closed — a WRONG image BRICKS the unit)
# ===========================================================================


class PreBurnGateCode(str, Enum):
    """Why a unit is/ isn't cleared for a live OTG burn."""

    CLEARED = "cleared"
    NOT_UNLOCKABLE_VERDICT = "not_unlockable_verdict"
    NO_RECOVERY_IMAGE = "no_recovery_image"
    IMAGE_INVALID = "image_invalid"
    MODEL_UNKNOWN = "model_unknown"
    MODEL_MISMATCH = "model_mismatch"
    RECOVERY_NOT_PRE_LOCK = "recovery_not_pre_lock"
    NOT_CONFIRMED = "not_confirmed"


@dataclass(frozen=True)
class PreBurnGate:
    """Verdict of the strict pre-burn validation gate."""

    cleared: bool
    code: PreBurnGateCode
    detail: str = ""

    def to_dict(self) -> dict:
        return {"cleared": self.cleared, "code": self.code.value, "detail": self.detail}


def validate_pre_burn(
    orch: "AmlogicUnlockOrchestration",
    *,
    recovery_image_date: date | None,
    confirm: bool,
) -> PreBurnGate:
    """The LAST gate before a destructive burn. Fail-closed on ANY doubt.

    A wrong / post-lock / cross-model image bricks the A113D, so this refuses
    unless EVERY one of these holds:
      * the orchestration verdict is UNLOCKABLE_OTG (not blocked / evidence-gap),
      * the orchestration carries NO blockers (image validated, model matched,
        tool present for the chosen sub-rail),
      * a recovery image path + a validated image result are present,
      * the recovery image's OWN firmware date is genuinely PRE-lock
        (``recovery_image_date < AMLOGIC_LOCK_START``) — downgrading to a build
        that is itself locked would not restore the unsigned-upload path,
      * the operator confirmed (``confirm=True``).

    ``recovery_image_date`` is the date of the IMAGE being flashed (not the
    unit's current date); the operator/manifest supplies it. ``None`` is
    refused — we never assume a recovery image is pre-lock.
    """
    if not confirm:
        return PreBurnGate(False, PreBurnGateCode.NOT_CONFIRMED,
                           "operator confirmation (--yes) not given")

    if not orch.plan or orch.plan.verdict is not OtgUnlockVerdict.UNLOCKABLE_OTG:
        v = orch.plan.verdict.value if orch.plan else "<none>"
        return PreBurnGate(
            False, PreBurnGateCode.NOT_UNLOCKABLE_VERDICT,
            f"lock-window verdict is '{v}', not unlockable_otg — refusing burn",
        )

    if orch.blockers:
        # Any unmet precondition (bad/missing image, model mismatch, no tool)
        # already pinned the orchestration to confirmation_required.
        if orch.image is None and not (orch.plan and orch.plan.steps):
            return PreBurnGate(False, PreBurnGateCode.NO_RECOVERY_IMAGE,
                               "no recovery image supplied")
        return PreBurnGate(
            False, PreBurnGateCode.IMAGE_INVALID,
            "orchestration has unmet blocker(s): " + "; ".join(orch.blockers),
        )

    if orch.image is None or not orch.image.valid:
        return PreBurnGate(False, PreBurnGateCode.NO_RECOVERY_IMAGE,
                           "no validated recovery image to write")

    if recovery_image_date is None:
        return PreBurnGate(
            False, PreBurnGateCode.RECOVERY_NOT_PRE_LOCK,
            "recovery image firmware date is UNKNOWN — refusing (cannot confirm "
            "the image is genuinely pre-lock; a locked recovery image would not "
            "restore the unsigned-upload path and a wrong build can brick the unit)",
        )
    if recovery_image_date >= AMLOGIC_LOCK_START:
        return PreBurnGate(
            False, PreBurnGateCode.RECOVERY_NOT_PRE_LOCK,
            f"recovery image date {recovery_image_date} is NOT before the "
            f"{AMLOGIC_LOCK_START} lock cutover — it is itself locked; downgrading "
            "to it would not restore SSH / unsigned upload. Refusing.",
        )

    # Independent model-identity gate (HIGH-1, 2026-06-02 review). Do NOT trust
    # the orchestration blocker to have caught a model problem — re-verify HERE,
    # the documented last fail-closed gate. By this point orch.image is a valid
    # recovery image about to be written; a model-unverified or cross-model
    # eMMC/OTG burn reliably hard-bricks the A113D (control-board swap only).
    rim = (orch.recovery_image_model or "").strip().lower()
    tm = (orch.miner_model or "").strip().lower()
    if not rim or not tm:
        return PreBurnGate(
            False, PreBurnGateCode.MODEL_UNKNOWN,
            f"model identity UNKNOWN (target '{orch.miner_model or '<unknown>'}', "
            f"recovery image '{orch.recovery_image_model or '<unknown>'}') — "
            "refusing: a model-unverified burn reliably bricks the A113D. "
            "Supply --model AND --recovery-model (they must match).",
        )
    if rim != tm:
        return PreBurnGate(
            False, PreBurnGateCode.MODEL_MISMATCH,
            f"recovery image model '{orch.recovery_image_model}' != target model "
            f"'{orch.miner_model}' — a cross-model burn reliably bricks the A113D.",
        )

    return PreBurnGate(True, PreBurnGateCode.CLEARED,
                       "all pre-burn preconditions satisfied (model match, valid "
                       "pre-lock image, tool/sub-rail ready, operator confirmed)")


# ===========================================================================
# POST-BURN LIVE VERIFICATION (the REAL unlock proof, gathered after boot)
# ===========================================================================
#
# "OTG burn accepted" is NOT "unlocked". The real proof is: the unit boots a
# pre-lock firmware DATE *and* its stock web-UI again accepts an unsigned
# upload (SSH restorable). Both facts are gathered LIVE — over the wire — and
# are injected here as async callables so tests mock all transport.


class PostBurnVerifyCode(str, Enum):
    """Outcome of the live post-burn re-fingerprint."""

    UNLOCK_VERIFIED = "unlock_verified"
    FW_DATE_NOT_PRE_LOCK = "fw_date_not_pre_lock"
    FW_DATE_UNKNOWN = "fw_date_unknown"
    UNSIGNED_UPLOAD_REJECTED = "unsigned_upload_rejected"
    PROBE_ERROR = "probe_error"


@dataclass(frozen=True)
class PostBurnVerification:
    """Result of verifying the downgrade actually unlocked the unit."""

    verified: bool
    code: PostBurnVerifyCode
    observed_fw_date: Optional[date] = None
    unsigned_upload_accepted: bool = False
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "verified": self.verified,
            "code": self.code.value,
            "observed_fw_date": (
                self.observed_fw_date.isoformat() if self.observed_fw_date else None
            ),
            "unsigned_upload_accepted": self.unsigned_upload_accepted,
            "detail": self.detail,
        }


#: Async seam: read the post-boot stock firmware date (``None`` if unreadable).
FwDateReader = Callable[[str], Awaitable[Optional[date]]]
#: Async seam: probe whether the post-boot stock web-UI accepts an unsigned
#: upgrade upload (True = accepted/unlocked). Must NOT actually flash; a
#: dry/HEAD probe of the upgrade CGI is enough.
UnsignedUploadProbe = Callable[[str], Awaitable[bool]]


async def verify_post_burn_unlock(
    ip: str,
    *,
    read_fw_date: FwDateReader,
    probe_unsigned_upload: UnsignedUploadProbe,
) -> PostBurnVerification:
    """Gather the REAL unlock proof after a burn (LIVE — over the wire).

    Fail-closed: a missing/post-lock date or a rejected unsigned upload is NOT
    a verified unlock. Any probe exception resolves to ``PROBE_ERROR`` (never
    an optimistic verified).
    """
    try:
        fw_date = await read_fw_date(ip)
    except Exception as exc:  # noqa: BLE001 - fail-closed
        return PostBurnVerification(
            False, PostBurnVerifyCode.PROBE_ERROR,
            detail=f"firmware-date probe failed: {exc}",
        )
    if fw_date is None:
        return PostBurnVerification(
            False, PostBurnVerifyCode.FW_DATE_UNKNOWN,
            detail="could not read system_filesystem_version after burn",
        )
    if fw_date >= AMLOGIC_LOCK_START:
        return PostBurnVerification(
            False, PostBurnVerifyCode.FW_DATE_NOT_PRE_LOCK,
            observed_fw_date=fw_date,
            detail=(
                f"post-burn firmware date {fw_date} is NOT pre-lock "
                f"(>= {AMLOGIC_LOCK_START}) — the downgrade did not take"
            ),
        )

    try:
        accepted = await probe_unsigned_upload(ip)
    except Exception as exc:  # noqa: BLE001 - fail-closed
        return PostBurnVerification(
            False, PostBurnVerifyCode.PROBE_ERROR,
            observed_fw_date=fw_date,
            detail=f"unsigned-upload probe failed: {exc}",
        )
    if not accepted:
        return PostBurnVerification(
            False, PostBurnVerifyCode.UNSIGNED_UPLOAD_REJECTED,
            observed_fw_date=fw_date,
            detail=(
                "pre-lock firmware date observed but the stock web-UI still "
                "rejects an unsigned upload — unlock NOT confirmed"
            ),
        )

    return PostBurnVerification(
        True, PostBurnVerifyCode.UNLOCK_VERIFIED,
        observed_fw_date=fw_date,
        unsigned_upload_accepted=True,
        detail=(
            f"UNLOCK VERIFIED: pre-lock firmware date {fw_date} observed AND the "
            "stock web-UI accepts an unsigned upload (SSH restorable). Ready to "
            "chain into the AMLOGIC_ROOTFS_WINDOW writer."
        ),
    )


# ===========================================================================
# LIVE EXECUTE (the operator --yes path: drive the burn + verify the unlock)
# ===========================================================================


class ExecuteState(str, Enum):
    """Top-level state of a live amlogic-unlock execution attempt."""

    #: Plan only / dry-run — nothing was driven.
    DRY_RUN = "dry_run"
    #: Refused at the pre-burn gate before any device contact.
    REFUSED_PRE_BURN = "refused_pre_burn"
    #: Burn tool/maskrom precondition failed (degrade, not a brick).
    BURN_PRECONDITION_FAILED = "burn_precondition_failed"
    #: Burn was driven but did not confirm a clean write.
    BURN_FAILED = "burn_failed"
    #: Burn confirmed-written but the post-burn unlock proof failed.
    BURN_OK_UNLOCK_UNVERIFIED = "burn_ok_unlock_unverified"
    #: Burn confirmed-written AND the downgrade unlock was verified live.
    UNLOCK_VERIFIED = "unlock_verified"


@dataclass(frozen=True)
class AmlogicUnlockExecution:
    """End-to-end live-execution envelope (drive + verify).

    Even on the happy path this STOPS at the rootfs-window hand-off: it never
    flashes DCENT_OS itself. ``proof_ladder_state`` stays in the toolbox
    vocabulary; the strongest non-dry-run state is ``device_online_after_upload``
    (a verified unlock), reflecting that DCENT_OS is not yet written.
    """

    ip: str
    state: ExecuteState
    proof_ladder_state: str
    device_contact: str
    pre_burn: Optional[PreBurnGate] = None
    maskrom: Optional[MaskromProbeResult] = None
    burn: Optional[BurnDriveResult] = None
    verification: Optional[PostBurnVerification] = None
    chains_into: str = ""
    detail: str = ""

    @property
    def unlocked(self) -> bool:
        return self.state is ExecuteState.UNLOCK_VERIFIED

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "state": self.state.value,
            "proof_ladder_state": self.proof_ladder_state,
            "device_contact": self.device_contact,
            "live_execution_boundary": LIVE_EXECUTION_BOUNDARY,
            "unlocked": self.unlocked,
            "pre_burn": self.pre_burn.to_dict() if self.pre_burn else None,
            "maskrom": self.maskrom.to_dict() if self.maskrom else None,
            "burn": self.burn.to_dict() if self.burn else None,
            "verification": self.verification.to_dict() if self.verification else None,
            "chains_into": self.chains_into,
            "detail": self.detail,
        }


async def execute_amlogic_unlock(
    orch: "AmlogicUnlockOrchestration",
    *,
    recovery_image_date: date | None,
    confirm: bool,
    read_fw_date: FwDateReader,
    probe_unsigned_upload: UnsignedUploadProbe,
    runner: Optional[SubprocessRunner] = None,
    maskrom_runner: Optional[SubprocessRunner] = None,
    burn_timeout_s: Optional[float] = None,
) -> AmlogicUnlockExecution:
    """Drive the real OTG burn for a CLEARED orchestration, then verify unlock.

    This is the ONLY function in the package that crosses the live-execution
    boundary, and it does so only when ``confirm=True`` AND the strict pre-burn
    gate clears. The sequence:

      1. Pre-burn gate (fail-closed; refuse a wrong/post-lock/cross-model image).
      2. Probe maskrom / world mode (refuse to burn a board not in world mode).
      3. Drive the burn (bounded subprocess; success requires rc==0 + marker).
      4. Post-burn live verification (pre-lock date + unsigned-upload accepted).
      5. Stop at the rootfs-window hand-off — never flash DCENT_OS here.

    All wire/USB/subprocess work is behind injectable seams so tests mock it.
    """
    ip = orch.ip

    gate = validate_pre_burn(orch, recovery_image_date=recovery_image_date,
                             confirm=confirm)
    if not confirm:
        return AmlogicUnlockExecution(
            ip=ip, state=ExecuteState.DRY_RUN,
            proof_ladder_state=PROOF_DRY_RUN_READY, device_contact="none",
            pre_burn=gate, detail="dry-run: no burn driven",
        )
    if not gate.cleared:
        return AmlogicUnlockExecution(
            ip=ip, state=ExecuteState.REFUSED_PRE_BURN,
            proof_ladder_state=PROOF_CONFIRMATION_REQUIRED, device_contact="none",
            pre_burn=gate, detail=f"refused at pre-burn gate: {gate.detail}",
        )

    # --- past the LIVE EXECUTION BOUNDARY from here ---
    tool_name = orch.tool.tool_name if (orch.tool and orch.tool.available) else ""
    tool_available = bool(orch.tool and orch.tool.available)
    sub_rail = orch.plan.sub_rail if orch.plan else None

    # The SD/OTG card-flash sub-rail needs no host tool and no maskrom probe —
    # it is an on-board recovery flow the operator triggers physically; we do
    # not drive a subprocess for it. World-mode is the only driven lane.
    if sub_rail is OtgSubRail.SD_OTG_CARD_FLASH:
        # Burn is operator-physical; we still gather the post-burn proof live.
        verification = await verify_post_burn_unlock(
            ip, read_fw_date=read_fw_date,
            probe_unsigned_upload=probe_unsigned_upload,
        )
        return _finalize_execution(ip, orch, gate, None, None, verification)

    # World-mode: probe maskrom, then drive the burn.
    maskrom = probe_maskrom_mode(
        tool_name or "aml_burn_tool", runner=maskrom_runner,
    )
    if not maskrom.in_maskrom:
        return AmlogicUnlockExecution(
            ip=ip, state=ExecuteState.BURN_PRECONDITION_FAILED,
            proof_ladder_state=PROOF_CONFIRMATION_REQUIRED, device_contact="usb-otg",
            pre_burn=gate, maskrom=maskrom,
            detail=f"burn precondition failed: {maskrom.detail}",
        )

    argv = build_aml_burn_tool_argv(orch.plan_ctx) if orch.plan_ctx else []
    # Prefer the resolved tool name as argv[0] if detected.
    if tool_name and argv:
        argv = [tool_name] + list(argv[1:])

    burn = drive_otg_burn(
        argv,
        confirm=confirm,
        tool_available=tool_available,
        in_maskrom=maskrom.in_maskrom,
        runner=runner,
        timeout_s=(
            burn_timeout_s if burn_timeout_s is not None
            else float(DEFAULT_BURN_TIMEOUT_S)
        ),
    )
    if not burn.success:
        state = (
            ExecuteState.BURN_PRECONDITION_FAILED
            if burn.code in (BurnDriveCode.REFUSED_PRECONDITION,
                             BurnDriveCode.TOOL_UNAVAILABLE,
                             BurnDriveCode.DEVICE_NOT_IN_MASKROM)
            else ExecuteState.BURN_FAILED
        )
        return AmlogicUnlockExecution(
            ip=ip, state=state,
            proof_ladder_state=PROOF_CONFIRMATION_REQUIRED, device_contact="usb-otg",
            pre_burn=gate, maskrom=maskrom, burn=burn,
            detail=f"burn not confirmed: {burn.detail}",
        )

    verification = await verify_post_burn_unlock(
        ip, read_fw_date=read_fw_date, probe_unsigned_upload=probe_unsigned_upload,
    )
    return _finalize_execution(ip, orch, gate, maskrom, burn, verification)


def _finalize_execution(
    ip: str,
    orch: "AmlogicUnlockOrchestration",
    gate: PreBurnGate,
    maskrom: Optional[MaskromProbeResult],
    burn: Optional[BurnDriveResult],
    verification: PostBurnVerification,
) -> AmlogicUnlockExecution:
    chains = orch.plan.chains_into if orch.plan else ""
    if verification.verified:
        return AmlogicUnlockExecution(
            ip=ip, state=ExecuteState.UNLOCK_VERIFIED,
            proof_ladder_state=PROOF_DEVICE_ONLINE_AFTER_UPLOAD,
            device_contact="usb-otg+wire",
            pre_burn=gate, maskrom=maskrom, burn=burn, verification=verification,
            chains_into=chains,
            detail=(
                "unlock VERIFIED live (pre-lock date + unsigned upload accepted). "
                "Next, separately, chain into the rootfs-window writer to land "
                "DCENT_OS — that is NOT driven here."
            ),
        )
    return AmlogicUnlockExecution(
        ip=ip, state=ExecuteState.BURN_OK_UNLOCK_UNVERIFIED,
        proof_ladder_state=PROOF_CONFIRMATION_REQUIRED,
        device_contact="usb-otg+wire",
        pre_burn=gate, maskrom=maskrom, burn=burn, verification=verification,
        detail=(
            "burn step completed but the live unlock proof did NOT confirm "
            f"({verification.code.value}: {verification.detail}). Not unlocked."
        ),
    )


__all__ = [
    # tool detection
    "AML_BURN_TOOL_CANDIDATES",
    "BurnToolAvailability",
    "detect_aml_burn_tool",
    # image validation
    "AML_IMAGE_V2_MAGIC",
    "MIN_PLAUSIBLE_IMAGE_BYTES",
    "ImageValidationCode",
    "ImageValidationResult",
    "validate_emmc_image",
    # locked-amlogic gate
    "LockedAmlogicGate",
    "is_locked_amlogic",
    # orchestration
    "AmlogicUnlockOrchestration",
    "orchestrate_amlogic_unlock",
    # strict pre-burn validation (fail-closed)
    "PreBurnGateCode",
    "PreBurnGate",
    "validate_pre_burn",
    # post-burn live verification
    "PostBurnVerifyCode",
    "PostBurnVerification",
    "FwDateReader",
    "UnsignedUploadProbe",
    "verify_post_burn_unlock",
    # live execute (the operator --yes path)
    "ExecuteState",
    "AmlogicUnlockExecution",
    "execute_amlogic_unlock",
    # re-exported planner surface (single source of truth)
    "AmlogicUnlockContext",
    "AmlogicUnlockPlan",
    "BurnDriveCode",
    "BurnDriveResult",
    "MaskromProbeResult",
    "OtgSubRail",
    "OtgUnlockVerdict",
    "classify_otg_unlock",
    "plan_amlogic_otg_unlock",
    "probe_maskrom_mode",
    "drive_otg_burn",
    "build_aml_sdc_burn_ini",
    "build_aml_burn_tool_argv",
    "render_aml_burn_tool_cmdline",
    "AMLOGIC_LOCK_START",
    "AMLOGIC_USB_BLOCK_START",
    "DEFAULT_BURN_TIMEOUT_S",
]
