# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bitmain post-July-2019 signature-bypass version matrix (PR-018, 2026-05-16).

This module encodes — as host-side, ``device_contact: none`` data — the
compiled bypassability matrix from
research/security/2026-05-16-bitmain-sig-bypass-version-matrix.md.

The goal: let ``dcent install``'s stock rail decide *up front* which web
signature-bypass method (if any) to attempt for a detected
``(board_class, model_family, firmware_date)``, instead of the current
trial-and-error ``build_signature_bypass`` → ``build_july2019_bypass``
sequence.

Scope is the **stock-Bitmain web-upload signature bypass** only (the CGI /
runme.sh web rail). The SD-card / rootfs-window / USB rails are *different*
install rails handled by the install planner's route registry — this module
deliberately returns ``NOT_WEB_SIGNATURE_RAIL`` for board classes whose
correct install path is not a web-signature defeat (BeagleBone / Amlogic /
CVitek), rather than pretending a bypass exists or blocking the *correct*
rail.

Design doctrine mirrors ``preflight.sku_psu_compat``: **strict on known-bad,
conservative on unknown.** Any cell the firmware-date parser cannot resolve
returns ``UNKNOWN_NEEDS_HARDWARE`` — never an optimistic "bypassable". A
wrong "bypassable" claim could send an operator down a bricking path, so the
table prefers ``UNKNOWN`` / ``NOT`` over an uncited optimistic cell.

Cross-references (every classification below is cited to an exact in-repo
``file:line`` in the matrix doc's §4 citation index):

- research/extractions/vnish-signature/sig_small/signature/readme.txt:1
  — VNish vendor README: CGI-overwrite works "until june 2019 and lower".
- research/security/BITMAIN_SIGNATURE_BYPASS.md:94-164,221-237
  — Jul-1-2019 CGI-OW live-confirmed; Jul-31-2019 exact-date RUNME path.
- research/security/FIRMWARE_SIGNING.md:281-294,347-353,435
  — CVE-2018-11220 patched post-2019; SSH disabled post-2019; hostname
  injection unverified.
- research/security/CONTROL_BOARD_SECURITY.md:512-541
  — BeagleBone has no sig wall; Amlogic/CVitek are non-web-signature rails.

This module is import-safe and pure-data; it is NOT yet wired into the
install planner (tracked follow-up PR-018-FU1 in the matrix doc §5).

D-Central Technologies, 2026 — PR-018 / R11-8.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Board-class classification
# ---------------------------------------------------------------------------


class SigBoardClass(str, Enum):
    """Control-board class relevant to the web-signature-bypass rail.

    ZYNQ        — C55/C71 Zynq-7000 (S9/S9i/S9j/T9/S17/S17 Pro/T17). The
                  ONLY class where a web-CGI signature bypass is a real
                  concept (RSA verification is software-only here).
    BEAGLEBONE  — BB18 (S19j / S19j Pro AM335x). No secure boot at any
                  level — there is no signature wall to bypass; install
                  is direct NAND / SD.
    AMLOGIC     — C76/C81/C83/CBE (A113D). Web-flash window is time-bounded
                  and is NOT a CGI/runme signature overwrite; the install
                  rail is rootfs-window / USB.
    CVITEK      — C88/CB8 (CV1835). RSA+AES eFuse-locked FIP; no web
                  signature bypass; persistence needs a re-injection toolkit.
    UNKNOWN     — board class not positively identified.
    """

    ZYNQ = "zynq"
    BEAGLEBONE = "beaglebone"
    AMLOGIC = "amlogic"
    CVITEK = "cvitek"
    UNKNOWN = "unknown"


# Model-family tokens → board class. Conservative: only models the corpus
# positively attests to a board class are mapped; everything else is
# UNKNOWN (which the resolver turns into UNKNOWN_NEEDS_HARDWARE).
# Cite: CONTROL_BOARD_SECURITY.md:673-678 (board ↔ model table) +
# BITMAIN_SIGNATURE_BYPASS.md:45 (S9/T9/S17 = pre-2019 Zynq bypass set).
_ZYNQ_MODEL_TOKENS: frozenset[str] = frozenset(
    {
        "S9", "S9I", "S9J", "S9SE",
        "T9", "T9+", "T9PLUS",
        "S17", "S17PRO", "S17+", "S17PLUS", "S17E",
        "T17", "T17+", "T17PLUS", "T17E",
    }
)
_BEAGLEBONE_MODEL_TOKENS: frozenset[str] = frozenset(
    # BB18 carrier — S19j / S19j Pro AM335x. Cite CONTROL_BOARD_SECURITY.md:673.
    # Note: S19j Pro also exists on Amlogic/CVitek carriers — model name
    # alone is ambiguous, so we DO NOT map bare "S19JPRO" here; the caller
    # must pass an explicit board_class hint for these. Only the explicit
    # BB token forms map.
    {"BB18", "S19J-BB", "S19JPRO-BB"}
)
_AMLOGIC_MODEL_TOKENS: frozenset[str] = frozenset(
    # C76/C81/C83/CBE. Cite CONTROL_BOARD_SECURITY.md:674-677.
    {"C76", "C81", "C83", "CBE", "S19XP-AML", "S21-AML", "S19KPRO-AML"}
)
_CVITEK_MODEL_TOKENS: frozenset[str] = frozenset(
    # C88/CB8. Cite CONTROL_BOARD_SECURITY.md:678.
    {"C88", "CB8", "CB4", "S19KPRO-CV", "S21-CV", "KS3", "KS5"}
)


def classify_board_class(
    raw_model: Optional[str],
    explicit_board_class: Optional[str] = None,
) -> SigBoardClass:
    """Classify the control-board class from a model string (or explicit hint).

    ``explicit_board_class`` wins when supplied — the install planner's
    fingerprint stage (``/etc/subtype`` / SoC probe) is far more reliable
    than a model-name token, and many model names (S19j Pro) span multiple
    carriers. Accepts the enum value strings ("zynq"/"beaglebone"/...).
    """
    if explicit_board_class:
        key = explicit_board_class.strip().lower()
        for member in SigBoardClass:
            if member.value == key:
                return member
        return SigBoardClass.UNKNOWN

    if not raw_model:
        return SigBoardClass.UNKNOWN
    upper = raw_model.strip().upper().replace(" ", "")
    # Strip a leading vendor word so "Antminer S9" → "S9".
    if upper.startswith("ANTMINER"):
        upper = upper[len("ANTMINER"):]
    # Exact-token membership first (handles the disambiguated *-BB / *-AML
    # / *-CV forms), then a coarse prefix scan for the bare Zynq set.
    if upper in _BEAGLEBONE_MODEL_TOKENS:
        return SigBoardClass.BEAGLEBONE
    if upper in _AMLOGIC_MODEL_TOKENS:
        return SigBoardClass.AMLOGIC
    if upper in _CVITEK_MODEL_TOKENS:
        return SigBoardClass.CVITEK
    if upper in _ZYNQ_MODEL_TOKENS:
        return SigBoardClass.ZYNQ
    # Coarse fallback ONLY for the unambiguous legacy Zynq line. S9/T9/S17/
    # T17 never shipped on a non-Zynq carrier. We match the longest token
    # first ("S17"/"T17" before "S9"/"T9") at the START of the cleaned
    # string so "S19..." / "S21..." never false-match "S9". S19+/S21 span
    # carriers and must use an explicit hint.
    for token in ("S17", "T17", "S9", "T9"):
        if upper.startswith(token):
            # Guard: the next char (if any) must NOT be a digit, so
            # "S9" matches "S9I"/"S9J"/"S9" but "S19..." can't reach here
            # anyway (doesn't start with the token) — defensive only.
            rest = upper[len(token):]
            if not rest or not rest[0].isdigit():
                return SigBoardClass.ZYNQ
    return SigBoardClass.UNKNOWN


# ---------------------------------------------------------------------------
# Firmware-date window classification (Zynq stock only)
# ---------------------------------------------------------------------------


class ZynqFwWindow(str, Enum):
    """Zynq stock firmware-date window relevant to the bypass boundary.

    PRE_JUL_2019    — ≤ 2019-06-30. CGI-overwrite + CVE-fileext applicable.
    JUL_1_2019      — the Jul-1-2019 pre-patch build (CGI-OW live-confirmed
                      on .206). Distinct from the Jul-31 security build.
    JUL_31_2019_EXACT — the exact "Wed Jul 31 16:18:27 CST 2019" /
                      "...201907311618..." build. VNish signature.exe
                      RUNME path is exact-date-gated to THIS build.
    JUL_2019_OTHER  — Jul 2019 but not the exact-31 build (e.g. Jul-30).
                      Our re-impl is UNKNOWN here.
    POST_JUL_2019   — ≥ 2019-08-01 (incl. 30.0.1.x security FW). No
                      attested web bypass — SD-card rail instead.
    UNKNOWN         — date string absent / unparseable.
    """

    PRE_JUL_2019 = "pre_jul_2019"
    JUL_1_2019 = "jul_1_2019"
    JUL_31_2019_EXACT = "jul_31_2019_exact"
    JUL_2019_OTHER = "jul_2019_other"
    POST_JUL_2019 = "post_jul_2019"
    UNKNOWN = "unknown"


# The exact Jul-31-2019 build markers. VNish's signature.exe validates the
# free-form date string; the bitmain update filename embeds the compact form.
# Cite: BITMAIN_SIGNATURE_BYPASS.md:148 + vnish-signature/.../readme.txt:1.
_JUL31_EXACT_NEEDLES: tuple[str, ...] = (
    "wed jul 31 16:18:27 cst 2019",
    "201907311618",
)

# Free-form Bitmain stock fw date format, e.g. "Mon Jul 1 11:19:33 CST 2019".
# Cite BITMAIN_SIGNATURE_BYPASS.md:32.
_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_FREEFORM_RE = re.compile(
    r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\w*\s+"
    r"(\d{1,2})\b.*?\b(\d{4})\b",
    re.IGNORECASE,
)
# Compact form e.g. "201907311618" (YYYYMMDDHHMM) inside an update filename.
_COMPACT_RE = re.compile(r"\b(20\d{2})(\d{2})(\d{2})\d{0,6}\b")


def _parse_fw_date(fw_version: str) -> Optional[tuple[int, int, int]]:
    """Best-effort (year, month, day) from a stock Bitmain fw-version string.

    Handles the free-form ``Mon Jul 1 11:19:33 CST 2019`` form and the
    compact ``...201907311618...`` update-filename form. Returns None when
    no date can be recovered (caller treats None as UNKNOWN).
    """
    if not fw_version:
        return None
    text = fw_version.strip().lower()

    m = _FREEFORM_RE.search(text)
    if m:
        mon = _MONTHS.get(m.group(1).lower()[:3])
        try:
            day = int(m.group(2))
            year = int(m.group(3))
        except ValueError:
            mon = None
        if mon and 1 <= day <= 31 and 2000 <= year <= 2099:
            return (year, mon, day)

    m = _COMPACT_RE.search(text)
    if m:
        try:
            year = int(m.group(1))
            mon = int(m.group(2))
            day = int(m.group(3))
        except ValueError:
            return None
        if 1 <= mon <= 12 and 1 <= day <= 31 and 2000 <= year <= 2099:
            return (year, mon, day)
    return None


def classify_zynq_fw_window(fw_version: Optional[str]) -> ZynqFwWindow:
    """Classify a Zynq stock firmware-version string into a bypass window.

    Conservative: an unparseable / empty string returns ``UNKNOWN`` (the
    resolver turns that into ``UNKNOWN_NEEDS_HARDWARE`` — never an
    optimistic "bypassable").
    """
    if not fw_version:
        return ZynqFwWindow.UNKNOWN
    low = fw_version.strip().lower()

    # Exact Jul-31-2019 security build wins regardless of parse — VNish's
    # signature.exe gates on this exact string. Cite BITMAIN_*:148.
    for needle in _JUL31_EXACT_NEEDLES:
        if needle in low:
            return ZynqFwWindow.JUL_31_2019_EXACT

    parsed = _parse_fw_date(fw_version)
    if parsed is None:
        return ZynqFwWindow.UNKNOWN
    year, mon, day = parsed

    if year < 2019 or (year == 2019 and mon <= 6):
        return ZynqFwWindow.PRE_JUL_2019
    if year == 2019 and mon == 7:
        if day == 1:
            return ZynqFwWindow.JUL_1_2019
        return ZynqFwWindow.JUL_2019_OTHER
    # year == 2019 and mon >= 8, or year > 2019.
    return ZynqFwWindow.POST_JUL_2019


# ---------------------------------------------------------------------------
# Bypass-method verdict
# ---------------------------------------------------------------------------


class BypassMethod(str, Enum):
    """The web-signature-bypass method the stock rail should attempt."""

    CGI_OVERWRITE = "cgi_overwrite"          # build_signature_bypass()
    RUNME_PATCHER = "runme_patcher"          # build_july2019_bypass()
    NOT_WEB_SIGNATURE_RAIL = "not_web_signature_rail"  # BB/AML/CV → other rail
    NOT_BYPASSABLE = "not_bypassable"        # corpus-attested no path
    UNKNOWN_NEEDS_HARDWARE = "unknown_needs_hardware"


class BypassVerdict(str, Enum):
    """Net stock-web-rail bypassability for the resolved target."""

    BYPASSABLE = "bypassable"
    CONDITIONALLY_BYPASSABLE = "conditionally_bypassable"
    NOT_WEB_SIGNATURE_RAIL = "not_web_signature_rail"
    NOT_BYPASSABLE = "not_bypassable"
    UNKNOWN_NEEDS_HARDWARE = "unknown_needs_hardware"


@dataclass
class SigBypassDecision:
    """Resolved bypass decision for a detected target.

    ``primary_method`` is what the planner should try first;
    ``fallback_methods`` are ordered alternatives. ``citation`` points at
    the matrix-doc row/citation that justifies the verdict so the operator
    (and any audit) can trace it.
    """

    board_class: SigBoardClass = SigBoardClass.UNKNOWN
    fw_window: ZynqFwWindow = ZynqFwWindow.UNKNOWN
    verdict: BypassVerdict = BypassVerdict.UNKNOWN_NEEDS_HARDWARE
    primary_method: BypassMethod = BypassMethod.UNKNOWN_NEEDS_HARDWARE
    fallback_methods: tuple[BypassMethod, ...] = ()
    citation: str = ""
    rationale: str = ""
    fallback_rail_hint: str = field(default="")  # e.g. "sd-card", "rootfs-window"


# Matrix doc:
# https://.../research/security/2026-05-16-bitmain-sig-bypass-version-matrix.md
_MATRIX_DOC = (
    "research/security/"
    "2026-05-16-bitmain-sig-bypass-version-matrix.md"
)


def classify_sig_bypass(
    raw_model: Optional[str],
    fw_version: Optional[str],
    explicit_board_class: Optional[str] = None,
) -> SigBypassDecision:
    """Resolve the web-signature-bypass decision for a detected target.

    Host-side, ``device_contact: none`` — consumes only the model string +
    firmware-version string the install planner's fingerprint stage already
    has. Returns a conservative :class:`SigBypassDecision`.

    The decision logic mirrors §3 of the matrix doc and is intentionally
    pessimistic: anything the parser cannot resolve, or any post-July-2019
    Zynq build with no attested web bypass, returns a non-optimistic
    verdict (``UNKNOWN_NEEDS_HARDWARE`` / ``NOT_BYPASSABLE`` /
    ``NOT_WEB_SIGNATURE_RAIL``), never ``BYPASSABLE``.
    """
    board = classify_board_class(raw_model, explicit_board_class)

    # Non-Zynq board classes: the CGI/runme web-signature rail does not
    # apply. This is NOT a "blocked" — it declares the wrong tool, the
    # install planner routes these to SD / rootfs-window / USB rails.
    if board == SigBoardClass.BEAGLEBONE:
        return SigBypassDecision(
            board_class=board,
            verdict=BypassVerdict.NOT_WEB_SIGNATURE_RAIL,
            primary_method=BypassMethod.NOT_WEB_SIGNATURE_RAIL,
            citation=f"{_MATRIX_DOC} row 8 [C19]",
            rationale=(
                "BeagleBone BB18 has no secure boot at any level — there is "
                "no web signature wall to bypass; install is direct NAND/SD."
            ),
            fallback_rail_hint="sd-card-or-direct-nand",
        )
    if board == SigBoardClass.AMLOGIC:
        return SigBypassDecision(
            board_class=board,
            verdict=BypassVerdict.NOT_WEB_SIGNATURE_RAIL,
            primary_method=BypassMethod.NOT_WEB_SIGNATURE_RAIL,
            citation=f"{_MATRIX_DOC} rows 9-11 [C20][C21]",
            rationale=(
                "Amlogic web-flash window is time-bounded and is NOT a "
                "CGI/runme signature overwrite; install rail is "
                "rootfs-window / USB-OTG (Sept-2025+ has no known bypass)."
            ),
            fallback_rail_hint="rootfs-window-or-usb-otg",
        )
    if board == SigBoardClass.CVITEK:
        return SigBypassDecision(
            board_class=board,
            verdict=BypassVerdict.NOT_BYPASSABLE,
            primary_method=BypassMethod.NOT_BYPASSABLE,
            citation=f"{_MATRIX_DOC} row 12 [C22]",
            rationale=(
                "CVitek FIP is RSA+AES eFuse-locked; no web signature "
                "bypass and no persistent stock-rail install via signature "
                "defeat (toolkit re-injection only)."
            ),
            fallback_rail_hint="toolkit-reinjection-non-persistent",
        )
    if board != SigBoardClass.ZYNQ:
        # UNKNOWN board — never optimistic.
        return SigBypassDecision(
            board_class=board,
            verdict=BypassVerdict.UNKNOWN_NEEDS_HARDWARE,
            primary_method=BypassMethod.UNKNOWN_NEEDS_HARDWARE,
            citation=f"{_MATRIX_DOC} §3 step 6",
            rationale=(
                "Board class not positively identified — conservative "
                "default is UNKNOWN, never bypassable."
            ),
        )

    # ---- Zynq: the only class with a real web-signature-bypass concept ----
    window = classify_zynq_fw_window(fw_version)

    if window == ZynqFwWindow.PRE_JUL_2019:
        return SigBypassDecision(
            board_class=board,
            fw_window=window,
            verdict=BypassVerdict.BYPASSABLE,
            primary_method=BypassMethod.CGI_OVERWRITE,
            fallback_methods=(BypassMethod.RUNME_PATCHER,),
            citation=f"{_MATRIX_DOC} rows 1-3 [C1][C3][C6]",
            rationale=(
                "VNish vendor README + our S9/T9/S17 verification: "
                "CGI-overwrite works on stock fw until June 2019 and lower; "
                "CVE-2018-11220 file-extension bypass also applies."
            ),
        )

    if window == ZynqFwWindow.JUL_1_2019:
        return SigBypassDecision(
            board_class=board,
            fw_window=window,
            verdict=BypassVerdict.BYPASSABLE,
            primary_method=BypassMethod.CGI_OVERWRITE,
            citation=f"{_MATRIX_DOC} row 4 [C7]",
            rationale=(
                "Live-confirmed on .206 (Jul-1-2019 pre-patch build): "
                "CGI-overwrite + arbitrary code execution + SSH re-enable."
            ),
        )

    if window == ZynqFwWindow.JUL_31_2019_EXACT:
        return SigBypassDecision(
            board_class=board,
            fw_window=window,
            verdict=BypassVerdict.BYPASSABLE,
            primary_method=BypassMethod.RUNME_PATCHER,
            citation=f"{_MATRIX_DOC} row 5 [C11][C12]",
            rationale=(
                "CGI-overwrite BLOCKED at the Jul-31 security build. The only "
                "attested path is the RUNME patcher — and as of 2026-06-02 it "
                "is PROVEN: VNish's signature.exe first-stage payload was "
                "fully decrypted (exploits.unlocker2_decrypt cracked the .NET "
                "AES-256-CBC IV/salt/password derivation — SHA256('error') "
                "password, 8-byte salt 0105060406090108, PBKDF2-SHA1(1000), "
                "seq key32+iv16, base64-text wrapper → verified tar.gz with "
                "runme.sh). signature.exe gates on this EXACT date string and "
                "this is exactly that build, so the reproduced payload applies "
                "directly. SD-card stays the hardware-level fallback."
            ),
            fallback_rail_hint="sd-card",
        )

    if window == ZynqFwWindow.JUL_2019_OTHER:
        return SigBypassDecision(
            board_class=board,
            fw_window=window,
            verdict=BypassVerdict.UNKNOWN_NEEDS_HARDWARE,
            primary_method=BypassMethod.RUNME_PATCHER,
            citation=f"{_MATRIX_DOC} row 6 [C14][C15]",
            rationale=(
                "Jul-2019 non-exact-31 build: CGI-overwrite BLOCKED; our "
                "RUNME re-impl works on SOME variants only (live Jul-30/31 "
                "returned 'Cannot Find Signature!!!'). Try RUNME but "
                "present SD-card as the reliable fallback; do not claim "
                "success pre-flight."
            ),
            fallback_rail_hint="sd-card",
        )

    if window == ZynqFwWindow.POST_JUL_2019:
        return SigBypassDecision(
            board_class=board,
            fw_window=window,
            verdict=BypassVerdict.NOT_BYPASSABLE,
            primary_method=BypassMethod.NOT_BYPASSABLE,
            citation=f"{_MATRIX_DOC} row 7 [C16][C17]",
            rationale=(
                "Aug-2019+ / 30.0.1.x security FW: no in-repo positive "
                "attestation of a working web bypass. SD-card rail is the "
                "corpus-recommended path (Zynq RSA_EN eFuse not burned)."
            ),
            fallback_rail_hint="sd-card",
        )

    # window == UNKNOWN — Zynq board but firmware date unparseable.
    return SigBypassDecision(
        board_class=board,
        fw_window=ZynqFwWindow.UNKNOWN,
        verdict=BypassVerdict.UNKNOWN_NEEDS_HARDWARE,
        primary_method=BypassMethod.UNKNOWN_NEEDS_HARDWARE,
        citation=f"{_MATRIX_DOC} §3 step 6",
        rationale=(
            "Zynq board but firmware-version string did not parse to a "
            "date — conservative default is UNKNOWN, never bypassable."
        ),
        fallback_rail_hint="sd-card",
    )


__all__ = [
    "SigBoardClass",
    "ZynqFwWindow",
    "BypassMethod",
    "BypassVerdict",
    "SigBypassDecision",
    "classify_board_class",
    "classify_zynq_fw_window",
    "classify_sig_bypass",
]
