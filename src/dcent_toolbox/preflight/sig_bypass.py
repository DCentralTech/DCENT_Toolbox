# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bitmain signature-bypass / install-rail FLASHABILITY table (R11-8, 2026-05-21).

Host-side, ``device_contact: none`` install-rail preflight. Given a detected
``(board_class, model_family, firmware date / build-string)`` this module
decides, *before any live-hardware contact*, whether a stock Bitmain unit is
flashable and **by which rail** — so ``dcent install`` / ``dcent doctor`` can
either start the right rail or REDIRECT to a different rail instead of
blindly trial-and-erroring the web-signature path on the wire.

This is the **binary-confirmed successor** to the prose web-signature-method
classifier in :mod:`dcent_toolbox.preflight.sig_bypass_matrix` (PR-018). That
module answers "which web-bypass *method* (CGI-overwrite vs runme-patcher)
should the stock web rail attempt"; THIS module answers the broader R11-8
question "is the unit flashable at all, and on which RAIL" using the full
14-row generation/rail table from::

    research/security/
    2026-05-21-bitmain-signature-bypass-version-table.md

The two are complementary and intentionally co-exist: the planner consults
this rail-flashability table first (FLASHABLE / CONDITIONAL / RAIL_SHIFT /
RSA_WALL / UNKNOWN_NEEDS_HARDWARE), and on a confidently web-flashable Zynq
cell it then asks :mod:`sig_bypass_matrix` *which* web method to call.

Design doctrine (mirrors :mod:`preflight.sku_psu_compat`): **strict on
known-bad, conservative on unknown.** Any cell we cannot confidently place in
the table resolves to ``UNKNOWN_NEEDS_HARDWARE`` — NEVER an optimistic
"flashable". A false "flashable" could send an operator down a bricking path.

Rail-shift rows (Zynq Aug-2019+, BeagleBone) are NOT reported as
"unflashable": the web signature path is the wrong tool, but the unit IS
flashable via SD-card (Zynq, ``RSA_EN`` eFuse not burned) or direct NAND/SD
(BB18, no secure boot). The verdict carries the *target rail* so the planner
REDIRECTS rather than failing.

This module is import-safe and pure-data. ``install_rail_preflight_checks``
remains advisory-only, but the core install planner also consumes the same
classifier as a hard gate for supported destructive stock-install plans.

D-Central Technologies, 2026 — campaign ask R11-8.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from enum import Enum
from typing import Optional

from dcent_toolbox.core.preflight import PreflightCheck, Severity


# ---------------------------------------------------------------------------
# Verdict + helper enums
# ---------------------------------------------------------------------------


class FlashVerdict(str, Enum):
    """Net install-rail flashability verdict for a detected stock target.

    FLASHABLE              — confidently web-flashable on the unit's own
                             rail (Gen-1 / Jul-1 pre-patch Zynq).
    CONDITIONAL            — flashable only under an exact-build or
                             time/hardware window (Jul-31 exact RUNME,
                             Amlogic pre-2024 / USB window); fallback rail
                             should be staged.
    RAIL_SHIFT             — the web signature path is the WRONG tool, but a
                             *different* rail (SD / NAND) IS flashable.
                             ``target_rail`` carries the redirect.
    RSA_WALL               — real, binary-confirmed RSA(-2048-SHA256) wall
                             with no persistent stock-rail bypass
                             (Gen-3 compiled validator / CVitek eFuse FIP).
    UNKNOWN_NEEDS_HARDWARE — not confidently in the table; conservative
                             default. NEVER an optimistic "flashable".
    """

    FLASHABLE = "FLASHABLE"
    CONDITIONAL = "CONDITIONAL"
    RAIL_SHIFT = "RAIL_SHIFT"
    RSA_WALL = "RSA_WALL"
    UNKNOWN_NEEDS_HARDWARE = "UNKNOWN_NEEDS_HARDWARE"


# Source-of-truth doc anchor for every cell's citation.
_SPEC_DOC = (
    "research/security/"
    "2026-05-21-bitmain-signature-bypass-version-table.md"
)


# ---------------------------------------------------------------------------
# The 14-row table (spec §2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SigBypassCell:
    """One row of the R11-8 signature-bypass / install-rail flashability table.

    Field shape follows §3 of the spec doc verbatim. ``fw_date_lo`` /
    ``fw_date_hi`` are inclusive bounds of the firmware-date window (``None``
    = open-ended); ``fw_exact`` is an exact build-string gate that takes
    precedence over the date window when set. ``citation`` points at the
    spec-doc table row so any verdict is auditable.
    """

    row: int                  # table row number (1..14)
    board_class: str          # "zynq" | "beaglebone" | "amlogic" | "cvitek"
    model_family: tuple[str, ...]  # canonical model tokens this row covers
    fw_date_lo: Optional[date]     # inclusive lower bound (None = open)
    fw_date_hi: Optional[date]     # inclusive upper bound (None = open)
    fw_exact: Optional[str]        # exact build-string gate (lowercased needle)
    validator_gen: int        # 1 = none, 2 = shell-openssl, 3 = compiled-FileParser
    sig_present: bool
    sig_strength: str         # "none" | "rsa2048_sha256" | "rsa_aes_efuse"
    install_rail: str         # "web_cgi" | "sd_card" | "nand_direct" | "usb_otg" | "fip_locked"
    bypass_method: str        # builder hint: see spec §3
    flashable: str            # raw table cell: "Y" | "N" | "C" | "rail-shift"
    rail_shift: bool          # True => web sig path N, but a different rail IS flashable
    confidence: str           # "HIGH" | "MEDIUM" | "LOW"
    citation: str


def _d(y: int, m: int, d: int) -> date:
    return date(y, m, d)


# Canonical board classes whose ONLY install rail is non-web (the spec's
# rail-shift / RSA-wall families). Model name alone is ambiguous for the
# S19j Pro line (BB / AML / CV carriers), so those rows are keyed on the
# explicit board_class hint, not the bare model token.
SIG_BYPASS_TABLE: tuple[SigBypassCell, ...] = (
    # ---- Rows 1-5: Gen-1 pre-July-2019 Zynq, NO signature check ----------
    SigBypassCell(
        row=1, board_class="zynq",
        model_family=("S9", "S9I", "S9J"),
        fw_date_lo=None, fw_date_hi=_d(2019, 6, 30), fw_exact=None,
        validator_gen=1, sig_present=False, sig_strength="none",
        install_rail="web_cgi", bypass_method="cgi_overwrite",
        flashable="Y", rail_shift=False, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 1",
    ),
    SigBypassCell(
        row=2, board_class="zynq",
        model_family=("S9D", "S9-DUAL"),
        fw_date_lo=None, fw_date_hi=_d(2019, 6, 30), fw_exact=None,
        validator_gen=1, sig_present=False, sig_strength="none",
        install_rail="web_cgi", bypass_method="cgi_overwrite",
        flashable="Y", rail_shift=False, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 2",
    ),
    SigBypassCell(
        row=3, board_class="zynq",
        model_family=("T9", "T9+", "T9PLUS"),
        fw_date_lo=None, fw_date_hi=_d(2019, 6, 30), fw_exact=None,
        validator_gen=1, sig_present=False, sig_strength="none",
        install_rail="web_cgi", bypass_method="cgi_overwrite",
        flashable="Y", rail_shift=False, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 3",
    ),
    SigBypassCell(
        row=4, board_class="zynq",
        model_family=("S17", "S17PRO", "S17+", "S17PLUS", "T17"),
        fw_date_lo=None, fw_date_hi=_d(2019, 6, 30), fw_exact=None,
        validator_gen=1, sig_present=False, sig_strength="none",
        install_rail="web_cgi", bypass_method="cve_2018_11220_fileext",
        flashable="Y", rail_shift=False, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 4",
    ),
    SigBypassCell(
        row=5, board_class="zynq",
        model_family=("L3+", "L3PLUS", "L3++"),
        fw_date_lo=None, fw_date_hi=_d(2019, 6, 30), fw_exact=None,
        validator_gen=1, sig_present=False, sig_strength="none",
        install_rail="web_cgi", bypass_method="cgi_overwrite",
        flashable="Y", rail_shift=False, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 5",
    ),
    # ---- Row 6: Jul-1-2019 pre-patch build, still web-flashable -----------
    SigBypassCell(
        row=6, board_class="zynq",
        model_family=("S9", "S9I"),
        fw_date_lo=_d(2019, 7, 1), fw_date_hi=_d(2019, 7, 1), fw_exact=None,
        validator_gen=1, sig_present=False, sig_strength="none",
        install_rail="web_cgi", bypass_method="cgi_overwrite",
        flashable="Y", rail_shift=False, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 6 (Jul-1 pre-patch, live .206)",
    ),
    # ---- Row 7: Jul-31-2019 EXACT security build, conditional RUNME -------
    SigBypassCell(
        row=7, board_class="zynq",
        model_family=("S9", "S9I"),
        fw_date_lo=None, fw_date_hi=None,
        fw_exact="wed jul 31 16:18:27 cst 2019",
        validator_gen=2, sig_present=True, sig_strength="rsa2048_sha256",
        install_rail="web_cgi", bypass_method="runme_patcher",
        flashable="C", rail_shift=False, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 7 (VNish signature.exe exact-date)",
    ),
    # Row 7 compact-filename alias of the same exact build.
    SigBypassCell(
        row=7, board_class="zynq",
        model_family=("S9", "S9I"),
        fw_date_lo=None, fw_date_hi=None,
        fw_exact="201907311618",
        validator_gen=2, sig_present=True, sig_strength="rsa2048_sha256",
        install_rail="web_cgi", bypass_method="runme_patcher",
        flashable="C", rail_shift=False, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 7 (compact build-string)",
    ),
    # ---- Rows 8/9: Jul-2019 (non-exact) + Aug-2019→30.0.1.x ---------------
    # Row 8 (our re-impl variant-dependent) covers Jul-2..Jul-30 2019.
    SigBypassCell(
        row=8, board_class="zynq",
        model_family=("S9", "S9I"),
        fw_date_lo=_d(2019, 7, 2), fw_date_hi=_d(2019, 7, 31), fw_exact=None,
        validator_gen=2, sig_present=True, sig_strength="rsa2048_sha256",
        install_rail="web_cgi", bypass_method="runme_patcher",
        flashable="C", rail_shift=False, confidence="MEDIUM",
        citation=f"{_SPEC_DOC} table row 8 (re-impl; SD fallback)",
    ),
    # Row 9: Aug-2019+ → SD-card rail-shift (eFuse not burned on Zynq).
    SigBypassCell(
        row=9, board_class="zynq",
        model_family=("S9", "S9I", "S9J", "S17", "S17PRO", "T17"),
        fw_date_lo=_d(2019, 8, 1), fw_date_hi=None, fw_exact=None,
        validator_gen=2, sig_present=True, sig_strength="rsa2048_sha256",
        install_rail="sd_card", bypass_method="sd_boot",
        flashable="rail-shift", rail_shift=True, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 9 (SD rail; RSA_EN eFuse not burned)",
    ),
    # ---- Row 10: BeagleBone BB18 — no secure boot, NAND/SD rail-shift -----
    SigBypassCell(
        row=10, board_class="beaglebone",
        model_family=("S19J", "S19JPRO", "BB18"),
        fw_date_lo=None, fw_date_hi=None, fw_exact=None,
        validator_gen=1, sig_present=False, sig_strength="none",
        install_rail="nand_direct", bypass_method="nand_reflash",
        flashable="rail-shift", rail_shift=True, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 10 (BB18 no secure boot)",
    ),
    # ---- Rows 11-13: Amlogic Gen-3 compiled FileParser RSA wall -----------
    # Row 11: pre-March-2024 web-UI flash window (conditional).
    SigBypassCell(
        row=11, board_class="amlogic",
        model_family=("S19J", "S19JPRO", "S19XP", "S19KPRO", "S21"),
        fw_date_lo=None, fw_date_hi=_d(2024, 2, 29), fw_exact=None,
        validator_gen=3, sig_present=True, sig_strength="rsa2048_sha256",
        install_rail="web_cgi", bypass_method="usb_unlock_kit",
        flashable="C", rail_shift=False, confidence="MEDIUM",
        citation=f"{_SPEC_DOC} table row 11 (pre-2024 web-flash window)",
    ),
    # Row 12: Mar-2024 .. Aug-2025 USB-OTG unlock window (conditional).
    SigBypassCell(
        row=12, board_class="amlogic",
        model_family=("S19JXP", "S21", "S21PRO", "S21XP", "S21+", "S21PLUS"),
        fw_date_lo=_d(2024, 3, 1), fw_date_hi=_d(2025, 8, 31), fw_exact=None,
        validator_gen=3, sig_present=True, sig_strength="rsa2048_sha256",
        install_rail="usb_otg", bypass_method="usb_unlock_kit",
        flashable="C", rail_shift=False, confidence="MEDIUM",
        citation=f"{_SPEC_DOC} table row 12 (USB-OTG unlock window)",
    ),
    # Row 13: Sept-2025+ signed U-Boot resets boot part → no known bypass.
    SigBypassCell(
        row=13, board_class="amlogic",
        model_family=("S19JXP", "S21", "S21PRO", "S21XP", "S21+", "S21PLUS"),
        fw_date_lo=_d(2025, 9, 1), fw_date_hi=None, fw_exact=None,
        validator_gen=3, sig_present=True, sig_strength="rsa2048_sha256",
        install_rail="fip_locked", bypass_method="none",
        flashable="N", rail_shift=False, confidence="MEDIUM",
        citation=f"{_SPEC_DOC} table row 13 (Sept-2025+ signed U-Boot)",
    ),
    # ---- Row 14: CVitek eFuse-locked FIP — no persistent stock rail -------
    SigBypassCell(
        row=14, board_class="cvitek",
        model_family=("S19KPRO", "S21", "KS3", "KS5", "S19XP"),
        fw_date_lo=None, fw_date_hi=None, fw_exact=None,
        validator_gen=3, sig_present=True, sig_strength="rsa_aes_efuse",
        install_rail="fip_locked", bypass_method="none",
        flashable="N", rail_shift=False, confidence="HIGH",
        citation=f"{_SPEC_DOC} table row 14 (CVitek FIP eFuse-locked)",
    ),
)


# ---------------------------------------------------------------------------
# Firmware build-string → date parsing (reused doctrine from sig_bypass_matrix)
# ---------------------------------------------------------------------------


_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
# Free-form Bitmain build string, e.g. "Mon Jul 1 11:19:33 CST 2019".
_FREEFORM_RE = re.compile(
    r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\w*\s+"
    r"(\d{1,2})\b.*?\b(\d{4})\b",
    re.IGNORECASE,
)
# Compact form, e.g. "...201907311618..." (YYYYMMDDHHMM) in an update filename.
_COMPACT_RE = re.compile(r"\b(20\d{2})(\d{2})(\d{2})\d{0,6}\b")


def parse_fw_build_date(fw_string: Optional[str]) -> Optional[date]:
    """Best-effort :class:`datetime.date` from a stock Bitmain build string.

    Handles the free-form ``Mon Jul 1 11:19:33 CST 2019`` form and the
    compact ``...201907311618...`` update-filename form. Returns ``None``
    when no valid date can be recovered (caller treats ``None`` as UNKNOWN,
    never as "flashable").
    """
    if not fw_string:
        return None
    text = fw_string.strip().lower()

    m = _FREEFORM_RE.search(text)
    if m:
        mon = _MONTHS.get(m.group(1).lower()[:3])
        try:
            day = int(m.group(2))
            year = int(m.group(3))
        except ValueError:
            mon = None
        if mon and 1 <= day <= 31 and 2000 <= year <= 2099:
            try:
                return date(year, mon, day)
            except ValueError:
                pass

    m = _COMPACT_RE.search(text)
    if m:
        try:
            year, mon, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
            return date(year, mon, day)
        except ValueError:
            return None
    return None


def _normalise_model(raw_model: Optional[str]) -> str:
    if not raw_model:
        return ""
    upper = raw_model.strip().upper().replace(" ", "")
    if upper.startswith("ANTMINER"):
        upper = upper[len("ANTMINER"):]
    return upper


def _normalise_board_class(raw: Optional[str]) -> str:
    if not raw:
        return ""
    return raw.strip().lower()


def _model_matches(cell: SigBypassCell, model: str) -> bool:
    """True if the normalised model token matches one of the cell's families."""
    if not model:
        return False
    if model in cell.model_family:
        return True
    # Allow a startswith match for the bare Zynq legacy line so "S9I"/"S9J"
    # reach the S9 rows, but never let "S19..." false-match "S9".
    for fam in cell.model_family:
        if fam in ("S9", "T9") and model.startswith(fam):
            rest = model[len(fam):]
            if not rest or not rest[0].isdigit():
                return True
    return False


# ---------------------------------------------------------------------------
# The resolved decision
# ---------------------------------------------------------------------------


@dataclass
class SigBypassResult:
    """Resolved install-rail flashability decision for a detected target.

    ``verdict`` is the load-bearing field. ``target_rail`` carries the rail
    the planner should use (the unit's own web rail when FLASHABLE/CONDITIONAL,
    or the redirect rail when RAIL_SHIFT). ``matched_row`` / ``citation`` make
    the verdict auditable back to the spec-doc table.
    """

    verdict: FlashVerdict = FlashVerdict.UNKNOWN_NEEDS_HARDWARE
    board_class: str = "unknown"
    model_family: str = ""
    matched_row: Optional[int] = None
    install_rail: str = ""
    target_rail: str = ""          # the rail the planner should use / redirect to
    bypass_method: str = "none"
    sig_present: bool = False
    sig_strength: str = "unknown"
    validator_gen: int = 0
    confidence: str = "LOW"
    rationale: str = ""
    citation: str = ""
    fw_date: Optional[date] = field(default=None)


# Verdict mapping from the raw table ``flashable`` cell.
_FLASHABLE_TO_VERDICT = {
    "Y": FlashVerdict.FLASHABLE,
    "C": FlashVerdict.CONDITIONAL,
    "N": FlashVerdict.RSA_WALL,
    "rail-shift": FlashVerdict.RAIL_SHIFT,
}


def _cell_in_window(cell: SigBypassCell, fw_date: Optional[date]) -> bool:
    """True if ``fw_date`` falls inside the cell's [lo, hi] window.

    Open-ended bounds (``None``) are treated as -inf / +inf. A cell with BOTH
    bounds ``None`` and no ``fw_exact`` is date-agnostic (e.g. BB18 / CVitek
    rows that depend only on board class) and matches any date — but only the
    *non-Zynq* board-class rows are date-agnostic; the Zynq rows always carry
    a window, so a Zynq row never matches a None date here.
    """
    if fw_date is None:
        # Date-agnostic rows (both bounds open) match a missing date; dated
        # rows do not (the caller resolves those to UNKNOWN).
        return cell.fw_date_lo is None and cell.fw_date_hi is None
    if cell.fw_date_lo is not None and fw_date < cell.fw_date_lo:
        return False
    if cell.fw_date_hi is not None and fw_date > cell.fw_date_hi:
        return False
    return True


def classify_sig_bypass(
    board_class: Optional[str],
    model_family: Optional[str] = None,
    fw_date: Optional[date] = None,
    fw_string: Optional[str] = None,
) -> SigBypassResult:
    """Resolve the install-rail flashability verdict for a detected target.

    Host-side, ``device_contact: none``. Consumes only the board-class hint,
    model string, and firmware date/build-string the install planner's
    fingerprint stage already has.

    Resolution order (spec §3): **exact-build match > date-window match >
    board-class default.** Conservative default for any unresolved cell =
    ``UNKNOWN_NEEDS_HARDWARE`` — never an optimistic "flashable".

    Args:
        board_class: "zynq" | "beaglebone" | "amlogic" | "cvitek" (the
            fingerprint SoC/board hint; far more reliable than a model name
            and required to disambiguate the S19j Pro carrier families).
        model_family: model token string (e.g. "S9", "Antminer S17 Pro").
        fw_date: parsed firmware :class:`datetime.date`, if the caller has it.
        fw_string: raw firmware build/version string; parsed for a date when
            ``fw_date`` is not supplied, and matched against exact-build gates.
    """
    bclass = _normalise_board_class(board_class)
    model = _normalise_model(model_family)
    needle = (fw_string or "").strip().lower()
    resolved_date = fw_date if fw_date is not None else parse_fw_build_date(fw_string)

    # 1) Exact-build gate wins (Jul-31-2019 RUNME path). Match within the
    #    declared board class so a stray needle can't cross families.
    for cell in SIG_BYPASS_TABLE:
        if cell.fw_exact and needle and cell.fw_exact in needle:
            if bclass and cell.board_class != bclass:
                continue
            if model and not _model_matches(cell, model):
                # exact-build needle present but model contradicts → skip.
                continue
            return _result_from_cell(cell, resolved_date)

    # 2) Board-class + model + date-window match.
    #    We require a positive board_class to place Zynq vs the non-web rails
    #    (model name alone is ambiguous for the S19j Pro line).
    if bclass:
        for cell in SIG_BYPASS_TABLE:
            if cell.fw_exact:
                continue  # exact-only rows handled above
            if cell.board_class != bclass:
                continue
            if model and not _model_matches(cell, model):
                continue
            if not _cell_in_window(cell, resolved_date):
                continue
            return _result_from_cell(cell, resolved_date)

        # Board class is known but no row matched. For the non-web rails
        # (BB / AML / CV) we can still give a board-class-level verdict even
        # without a model match, because the rail itself is board-determined.
        fallback = _board_class_fallback(bclass, resolved_date)
        if fallback is not None:
            return fallback

    # 3) Conservative default — never optimistic.
    return SigBypassResult(
        verdict=FlashVerdict.UNKNOWN_NEEDS_HARDWARE,
        board_class=bclass or "unknown",
        model_family=model,
        matched_row=None,
        target_rail="",
        bypass_method="none",
        confidence="LOW",
        rationale=(
            "Target not confidently placed in the R11-8 table "
            "(board class / model / firmware date unresolved). Conservative "
            "default is UNKNOWN_NEEDS_HARDWARE — never an optimistic "
            "'flashable'. Re-run after fingerprint or supply a board-class "
            "hint + firmware build string."
        ),
        citation=f"{_SPEC_DOC} §3 conservative default",
        fw_date=resolved_date,
    )


def _result_from_cell(cell: SigBypassCell, fw_date: Optional[date]) -> SigBypassResult:
    verdict = _FLASHABLE_TO_VERDICT.get(
        cell.flashable, FlashVerdict.UNKNOWN_NEEDS_HARDWARE
    )
    # target_rail: for RAIL_SHIFT the redirect rail; otherwise the unit's own
    # rail (web for FLASHABLE/CONDITIONAL Zynq, fip_locked for RSA_WALL).
    target_rail = cell.install_rail
    rationale = _RATIONALE_BY_VERDICT.get(verdict, "")
    return SigBypassResult(
        verdict=verdict,
        board_class=cell.board_class,
        model_family="/".join(cell.model_family),
        matched_row=cell.row,
        install_rail=cell.install_rail,
        target_rail=target_rail,
        bypass_method=cell.bypass_method,
        sig_present=cell.sig_present,
        sig_strength=cell.sig_strength,
        validator_gen=cell.validator_gen,
        confidence=cell.confidence,
        rationale=rationale,
        citation=cell.citation,
        fw_date=fw_date,
    )


_RATIONALE_BY_VERDICT = {
    FlashVerdict.FLASHABLE: (
        "Confidently web-flashable on the unit's own rail (no/transitional "
        "signature wall). Start the web rail; consult sig_bypass_matrix for "
        "the exact bypass method."
    ),
    FlashVerdict.CONDITIONAL: (
        "Flashable only under an exact-build or time/hardware window. Attempt "
        "the indicated method but STAGE a fallback rail (SD/USB); do not "
        "claim success pre-flight."
    ),
    FlashVerdict.RAIL_SHIFT: (
        "The web signature path is the WRONG tool here — but the unit IS "
        "flashable via the indicated rail (SD-card on Zynq, RSA_EN eFuse not "
        "burned; direct NAND/SD on BB18, no secure boot). REDIRECT to that "
        "rail; do not report 'unflashable'."
    ),
    FlashVerdict.RSA_WALL: (
        "Real, binary-confirmed RSA(-2048-SHA256) wall (Gen-3 compiled "
        "FileParser / CVitek eFuse-locked FIP). No persistent stock-rail "
        "bypass; web/USB signature defeat is architecturally impossible. "
        "Control-board swap or non-persistent toolkit re-injection only."
    ),
    FlashVerdict.UNKNOWN_NEEDS_HARDWARE: (
        "Not confidently placed in the table — conservative default."
    ),
}


def _board_class_fallback(
    bclass: str, fw_date: Optional[date]
) -> Optional[SigBypassResult]:
    """Board-class-level verdict when the model didn't match a specific row.

    Only the non-web board classes (BB / AML / CV) have a rail that is
    board-determined regardless of the exact model. Zynq returns ``None``
    here (its verdict is firmware-date-dependent, so an unresolved Zynq cell
    must fall through to UNKNOWN).
    """
    if bclass == "beaglebone":
        cell = _find_row(10)
        return _result_from_cell(cell, fw_date)
    if bclass == "cvitek":
        cell = _find_row(14)
        return _result_from_cell(cell, fw_date)
    if bclass == "amlogic":
        # Amlogic rail is real-RSA at every generation; without a date we
        # cannot tell the (conditional) pre-2024 window from the (N) Sept-2025+
        # build, so be conservative: RSA_WALL-class needs hardware/date to
        # downgrade to CONDITIONAL.
        return SigBypassResult(
            verdict=FlashVerdict.UNKNOWN_NEEDS_HARDWARE,
            board_class="amlogic",
            matched_row=None,
            target_rail="rootfs-window-or-usb-otg",
            bypass_method="usb_unlock_kit",
            sig_present=True,
            sig_strength="rsa2048_sha256",
            validator_gen=3,
            confidence="MEDIUM",
            rationale=(
                "Amlogic Gen-3 compiled-FileParser RSA wall is real at every "
                "build. Without a firmware date we cannot tell the pre-2024 "
                "web window (CONDITIONAL) from Sept-2025+ (no known bypass) — "
                "conservative default is UNKNOWN_NEEDS_HARDWARE. Supply a "
                "build date to resolve to a specific row."
            ),
            citation=f"{_SPEC_DOC} table rows 11-13 (date needed)",
            fw_date=fw_date,
        )
    return None


def _find_row(n: int) -> SigBypassCell:
    for cell in SIG_BYPASS_TABLE:
        if cell.row == n:
            return cell
    raise KeyError(f"no table row {n}")


# ---------------------------------------------------------------------------
# Advisory preflight aggregation (mirrors sku_psu_compat — non-gating)
# ---------------------------------------------------------------------------


def install_rail_preflight_checks(result: SigBypassResult) -> list[PreflightCheck]:
    """Produce ADVISORY ``PreflightCheck`` rows for an install-rail verdict.

    This is informational only — it never returns a BLOCKER. The core planner
    has its own supported-destructive hard gate using the same classifier; this
    helper stays non-gating for UI/reporting surfaces.

    Severity ladder:
        FLASHABLE / RAIL_SHIFT      -> INFO  (actionable, not a problem)
        CONDITIONAL                 -> WARNING (stage a fallback)
        RSA_WALL                    -> WARNING (no stock-rail path; not a code blocker)
        UNKNOWN_NEEDS_HARDWARE      -> INFO  (re-run after fingerprint)
    """
    v = result.verdict
    row = f" (table row {result.matched_row})" if result.matched_row else ""
    detail_tail = (
        f" Verdict={v.value}; rail={result.target_rail or result.install_rail or 'n/a'}; "
        f"method={result.bypass_method}; confidence={result.confidence}. "
        f"{result.rationale} See {result.citation}."
    )

    if v == FlashVerdict.FLASHABLE:
        return [PreflightCheck(
            Severity.INFO,
            f"Install rail: web-flashable{row}",
            f"{result.board_class} {result.model_family} is confidently "
            f"web-flashable.{detail_tail}",
        )]
    if v == FlashVerdict.CONDITIONAL:
        return [PreflightCheck(
            Severity.WARNING,
            f"Install rail: conditional{row}",
            f"{result.board_class} {result.model_family} is flashable only "
            f"under an exact-build / time-window. Stage a fallback rail.{detail_tail}",
        )]
    if v == FlashVerdict.RAIL_SHIFT:
        return [PreflightCheck(
            Severity.INFO,
            f"Install rail: REDIRECT to {result.target_rail}{row}",
            f"{result.board_class} {result.model_family}: the web signature "
            f"rail is the wrong tool, but the unit IS flashable via "
            f"{result.target_rail}.{detail_tail}",
        )]
    if v == FlashVerdict.RSA_WALL:
        return [PreflightCheck(
            Severity.WARNING,
            f"Install rail: RSA wall — no persistent stock-rail bypass{row}",
            f"{result.board_class} {result.model_family} has a real, "
            f"binary-confirmed RSA wall.{detail_tail}",
        )]
    # UNKNOWN_NEEDS_HARDWARE
    return [PreflightCheck(
        Severity.INFO,
        "Install rail: unknown — needs hardware / fingerprint",
        f"Could not confidently classify the install rail.{detail_tail}",
    )]


__all__ = [
    "FlashVerdict",
    "SigBypassCell",
    "SIG_BYPASS_TABLE",
    "SigBypassResult",
    "classify_sig_bypass",
    "install_rail_preflight_checks",
    "parse_fw_build_date",
]
