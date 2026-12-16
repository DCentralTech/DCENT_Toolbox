# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Amlogic-A113D (``am3-aml``) safe-install route detection + fail-closed board gate.

This module is **Milestone C1** of PLAN-C — pure, offline **detection + a
fail-closed board-ID safety gate** for installing our own open-source DCENT_OS
onto D-Central's owned Amlogic-A113D Antminers. It contacts **no hardware**: it
consumes identity signals another layer already surfaced (a detector ``Miner``,
a preflight ``MinerState``, a simulator ``DeviceProfile``, or a plain signals
``dict``) and answers one question — *is this a supported Amlogic-AXG board, and
which install route applies?* — refusing (fail-closed) when it cannot POSITIVELY
identify one.

Board identity (PLAN-C deliverable 04/06): Amlogic Meson **AXG** (A113-series,
likely A113D), ``axg_s400`` derivative, ``Platform:0x0811``, **BHB56xx** control
board family (S19 XP / S19K Pro BM1366 NoPic / S21 — DISTINCT SKUs; do not equate S19k with S21), ``/dev/nand_env`` boot-slot,
``axg_s400_antminer.dtb``.

Design (the safety spine every later milestone hangs off):

* **Positive-ID or refuse.** A supported board must resolve to a BHB56xx
  Amlogic-AXG SKU (:data:`~dcent_toolbox.core.board_catalog.AMLOGIC_AXG_BOARD_TARGETS`).
  Anything not positively identified returns a **BLOCKER** (and
  :func:`require_supported_am3aml_board` / :meth:`Am3amlRoutePlan.raise_for_gate`
  raise) — never a soft pass. This mirrors the toolbox's existing evidence-gap
  fail-closed posture (``core.evidence_gap``, ``preflight.detect_board_family``).
* **Ranked route table** (PLAN-C §"Route table"): the manufacturer's own
  **vendor-SD-recovery** image is the preferred route (no offensive technique),
  with operator-held-SSH and the newer-board U-Boot switch as lower-ranked
  fallbacks.
* **Model-match guard** (PLAN-C §5): a requested image whose model differs from
  the detected board rev (e.g. an S19-XP image against an S19K board) surfaces a
  BLOCKER — the S19-XP payload boots+burns on the same AXG SoC but its
  kernel/DTB/hashboard config will not match a different rev.

Host-only exact vendor source analysis and ordinary-file preparation are
implemented below; they do not perform vendor-SD orchestration or installation.
**NOT implemented here (later milestones, clearly stubbed below):** C2
backup-first enforcement, device-side C3 orchestration, C4 the signature-checked
``fw_setenv`` install + A/B rollback, C5 the operator runbook. Calling those
stubs raises :class:`NotImplementedError`. Support D-Central: https://d-central.tech/fund/
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from dcent_toolbox.core.board_catalog import (
    AMLOGIC_AXG_BOARD_TARGETS,
    AMLOGIC_AXG_CONTROL_BOARD,
    is_amlogic_axg_board_target,
    resolve_asic_for_target,
    resolve_board_family,
)
from dcent_toolbox.core.preflight import PreflightCheck, Severity

__all__ = [
    "MILESTONE",
    "FUND_URL",
    "AM3AML_BOARD_FAMILY",
    "AM3AML_CONTROL_BOARD",
    "AM3AML_BOOT_SLOT_DEVICE",
    "AM3AML_DTB",
    "AM3AML_PLATFORM_HEX",
    "Am3amlRoute",
    "ROUTE_VENDOR_SD_RECOVERY",
    "ROUTE_OPERATOR_SSH",
    "ROUTE_UBOOT_USB_SWITCH",
    "AM3AML_ROUTES",
    "Am3amlSignals",
    "Am3amlClassification",
    "Am3amlRoutePlan",
    "Am3amlGateError",
    "collect_am3aml_signals",
    "classify_am3aml_board",
    "select_am3aml_route",
    "plan_am3aml_install",
    "require_supported_am3aml_board",
    "UBOOT_USB_SWITCH_ENV",
    "plan_uboot_usb_switch_unlock",
    "enforce_backup_first",
    "prepare_vendor_sd_recovery",
    "install_dcentos_am3aml",
]

MILESTONE = "C1"
FUND_URL = "https://d-central.tech/fund/"

# Canonical am3-aml (Amlogic-AXG) identity facts (PLAN-C deliverable 04/06).
AM3AML_BOARD_FAMILY = "amlogic"
AM3AML_CONTROL_BOARD = AMLOGIC_AXG_CONTROL_BOARD  # umbrella label only; S19k needs BHB5690x allowlist
AM3AML_BOOT_SLOT_DEVICE = "/dev/nand_env"
AM3AML_DTB = "axg_s400_antminer.dtb"
AM3AML_PLATFORM_HEX = "0x0811"

# Post-2025 AML USB download-mode selector. On later locked Amlogic boards the
# stock SD-recovery handler is disabled (SD burn no longer boots), but Bitmain's
# own U-Boot exposes a ``bitmain_usb_switch`` environment variable that, when
# set, boots the board into Amlogic USB download mode so the Amlogic USB Burning
# Tool can re-image it over micro-USB. This is a vendor boot-mode toggle, not an
# unlock. Provenance: third-party OSINT (internal RE record, 2026-07-16) —
# UNVERIFIED on our fleet; the planner below is verify-first + fail-closed and
# contacts no device.
UBOOT_USB_SWITCH_ENV = "bitmain_usb_switch"

# AXG hardware corroboration markers — any one raises confidence beyond the bare
# "amlogic" family (A113 SoC id, axg_s400 platform/dtb, the 0x0811 platform code,
# the BHB56xx control board, or the /dev/nand_env boot-slot device).
_AXG_HW_MARKERS: tuple[str, ...] = (
    "axg_s400_antminer",
    "axg_s400",
    "axg-s400",
    "meson-axg",
    "a113",
    "0x0811",
    "bhb56",
    "nand_env",
)

# Tokens that positively mark the board as amlogic-class at all.
_AMLOGIC_TOKENS: tuple[str, ...] = ("amlogic", "axg", "a113", "meson-axg", "bhb56")

# Model/SKU token -> canonical amlogic-* board_target. Ordered most-specific
# first so "s19j xp"/"s21 xp"/"s21 pro" win before the shorter "s19"/"s21"
# tokens can swallow them (the same disambiguation ordering the preflight
# classifier documents).
_AXG_MODEL_MAP: tuple[tuple[str, str], ...] = (
    ("s19k", "amlogic-s19k"),
    ("s19j xp", "amlogic-s19jxp"),
    ("s19jxp", "amlogic-s19jxp"),
    ("s19 xp", "amlogic-s19xp"),
    ("s19xp", "amlogic-s19xp"),
    ("s21 xp", "amlogic-s21xp"),
    ("s21xp", "amlogic-s21xp"),
    ("s21 pro", "amlogic-s21pro"),
    ("s21pro", "amlogic-s21pro"),
    ("s21", "amlogic-s21"),
)


# ── Ranked route table (PLAN-C §"Route table") ──────────────────────────────
@dataclass(frozen=True)
class Am3amlRoute:
    """One install route for getting DCENT_OS onto an owned am3-aml unit."""

    route_id: str
    rank: int  # 1 = preferred (safest / most reversible)
    title: str
    brick_risk: str
    reversibility: str
    preconditions: tuple[str, ...]
    verify_before_use: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "route_id": self.route_id,
            "rank": self.rank,
            "title": self.title,
            "brick_risk": self.brick_risk,
            "reversibility": self.reversibility,
            "preconditions": list(self.preconditions),
            "verify_before_use": list(self.verify_before_use),
        }


ROUTE_VENDOR_SD_RECOVERY = Am3amlRoute(
    route_id="am3aml-vendor-sd-recovery",
    rank=1,
    title="Vendor SD recovery -> older SSH-open stock -> SSH-install DCENT_OS",
    brick_risk="low-med",  # total eMMC wipe, but it is Bitmain's own image; halts on completion
    reversibility="high",  # vendor image re-flashable; backup-first
    preconditions=(
        "physical SD slot access",
        "board confirmed Amlogic-AXG (positive board-ID)",
        "model-matched vendor recovery image staged",
    ),
    verify_before_use=(
        "board is Amlogic-AXG AND board/EEPROM ID read",
        "recovery image model-matches the board rev",
        "full backup captured and verified (enforced in Milestone C2)",
    ),
)

ROUTE_OPERATOR_SSH = Am3amlRoute(
    route_id="am3aml-operator-ssh",
    rank=2,
    title="Operator-held SSH on an already-serviceable unit -> safe install directly",
    brick_risk="low",  # with the fw_setenv path
    reversibility="high",  # A/B slot + backup
    preconditions=(
        "operator already has a shell on a unit they control",
        "board confirmed Amlogic-AXG (positive board-ID)",
    ),
    verify_before_use=(
        "writable env + free boot slot + signature-valid image",
        "full backup captured and verified (enforced in Milestone C2)",
    ),
)

ROUTE_UBOOT_USB_SWITCH = Am3amlRoute(
    route_id="am3aml-uboot-usb-switch",
    rank=3,
    title="Newer-board U-Boot option (bitmain_usb_switch=1, PLAN-C deliverable 07)",
    brick_risk="med",  # unverified on our fleet
    reversibility="med",
    preconditions=(
        "post-2025 AML board where SD recovery does not apply",
        "board confirmed Amlogic-AXG (positive board-ID)",
    ),
    verify_before_use=(
        "the bitmain_usb_switch option exists on the specific U-Boot build",
        "else fall back to the vendor-SD-recovery route",
    ),
)

#: All am3-aml routes, ordered by preference (rank 1 first).
AM3AML_ROUTES: tuple[Am3amlRoute, ...] = (
    ROUTE_VENDOR_SD_RECOVERY,
    ROUTE_OPERATOR_SSH,
    ROUTE_UBOOT_USB_SWITCH,
)


# ── Normalized identity signals ─────────────────────────────────────────────
@dataclass(frozen=True)
class Am3amlSignals:
    """Board-identity signals normalized from an arbitrary source.

    Populated by :func:`collect_am3aml_signals` from a detector ``Miner``, a
    preflight ``MinerState``, a simulator ``DeviceProfile``, or a plain ``dict``.
    ``haystack`` is the lower-cased concatenation of every identity string the
    source exposed — the classifier scans it for AXG markers + SKU tokens.
    """

    source_kind: str = "unknown"
    board_family: str = ""
    board_target: str = ""
    model: str = ""
    soc: str = ""
    arch: str = ""
    asic: str = ""
    control_board: str = ""
    dtb: str = ""
    platform_hex: str = ""
    haystack: str = ""

    def to_dict(self) -> dict:
        return {
            "source_kind": self.source_kind,
            "board_family": self.board_family,
            "board_target": self.board_target,
            "model": self.model,
            "soc": self.soc,
            "arch": self.arch,
            "asic": self.asic,
            "control_board": self.control_board,
            "dtb": self.dtb,
            "platform_hex": self.platform_hex,
        }


@dataclass(frozen=True)
class Am3amlClassification:
    """The board-ID verdict for a set of signals."""

    is_amlogic_axg: bool
    supported: bool
    board_target: str
    model: str
    control_board: str
    asic: str
    confidence: str  # "high" | "medium" | "low" | "none"
    evidence: tuple[str, ...]
    signals: Am3amlSignals

    def to_dict(self) -> dict:
        return {
            "is_amlogic_axg": self.is_amlogic_axg,
            "supported": self.supported,
            "board_target": self.board_target,
            "model": self.model,
            "control_board": self.control_board,
            "asic": self.asic,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "signals": self.signals.to_dict(),
        }


class Am3amlGateError(Exception):
    """Raised when the fail-closed am3-aml board-ID gate refuses to proceed."""


@dataclass(frozen=True)
class Am3amlRoutePlan:
    """The offline route-detection + gate result for one target.

    ``device_contact`` is always ``"none"`` — this is a local, read-only planner.
    """

    identified: bool  # positively identified a SUPPORTED Amlogic-AXG board
    refused: bool  # fail-closed board-ID refusal
    classification: Am3amlClassification
    route: Optional[Am3amlRoute]
    blockers: tuple[PreflightCheck, ...] = ()
    warnings: tuple[PreflightCheck, ...] = ()
    info: tuple[PreflightCheck, ...] = ()
    device_contact: str = "none"
    milestone: str = MILESTONE

    @property
    def route_id(self) -> str:
        return self.route.route_id if self.route else ""

    @property
    def ok_to_proceed(self) -> bool:
        """True only when a supported board is identified AND no blocker fired.

        Note: passing the gate authorizes the *next planning step*, NOT a flash —
        the backup-first / signature / rollback gates (Milestones C2-C4) still
        apply on top of this.
        """
        return self.identified and not self.refused and not self.blockers

    def raise_for_gate(self) -> "Am3amlRoutePlan":
        """Raise :class:`Am3amlGateError` unless :attr:`ok_to_proceed`."""
        if not self.ok_to_proceed:
            detail = "; ".join(
                f"{c.label}: {c.detail}" for c in self.blockers
            ) or "am3-aml board-ID gate refused (no positively-identified supported board)"
            raise Am3amlGateError(detail)
        return self

    def to_dict(self) -> dict:
        return {
            "milestone": self.milestone,
            "device_contact": self.device_contact,
            "identified": self.identified,
            "refused": self.refused,
            "ok_to_proceed": self.ok_to_proceed,
            "route": self.route.to_dict() if self.route else None,
            "classification": self.classification.to_dict(),
            "blockers": [_check_dict(c) for c in self.blockers],
            "warnings": [_check_dict(c) for c in self.warnings],
            "info": [_check_dict(c) for c in self.info],
        }


def _check_dict(check: PreflightCheck) -> dict:
    return {"severity": check.severity.value, "label": check.label, "detail": check.detail}


# ── Signal collection ───────────────────────────────────────────────────────
def _lower_join(*parts: Any) -> str:
    return " ".join(str(p) for p in parts if p).lower()


def collect_am3aml_signals(source: Any) -> Am3amlSignals:
    """Normalize board-identity signals from an arbitrary source.

    Accepts (duck-typed, most-specific first):

    * a plain ``dict`` of signals (``board_target`` / ``board_family`` / ``model``
      / ``soc`` / ``arch`` / ``control_board`` / ``dtb`` / ``platform`` /
      ``asic`` / ``markers`` / ``text``);
    * a simulator ``DeviceProfile`` (has ``gather_extra`` + ``board_target``);
    * a preflight ``MinerState`` (has ``firmware_type`` + ``mtd_lines``);
    * a detector ``Miner`` (has ``.platform``).

    Never contacts a device — it only reads fields already gathered.
    """
    if isinstance(source, dict):
        return _signals_from_dict(source)
    if hasattr(source, "gather_extra") and hasattr(source, "board_target"):
        return _signals_from_device_profile(source)
    if hasattr(source, "firmware_type") and hasattr(source, "mtd_lines"):
        return _signals_from_miner_state(source)
    if hasattr(source, "platform"):
        return _signals_from_miner(source)
    # Last resort: a bare string or an unknown object — treat str() as haystack.
    text = "" if source is None else str(source)
    return Am3amlSignals(source_kind="raw", haystack=text.lower())


def _signals_from_dict(d: dict) -> Am3amlSignals:
    markers = d.get("markers") or d.get("evidence") or ()
    markers_txt = markers if isinstance(markers, str) else " ".join(str(m) for m in markers)
    platform_hex = str(d.get("platform_hex") or d.get("platform") or "")
    board_target = str(d.get("board_target") or "")
    board_family = str(d.get("board_family") or "")
    model = str(d.get("model") or "")
    soc = str(d.get("soc") or "")
    arch = str(d.get("arch") or "")
    asic = str(d.get("asic") or "")
    control_board = str(d.get("control_board") or "")
    dtb = str(d.get("dtb") or "")
    return Am3amlSignals(
        source_kind="dict",
        board_family=board_family,
        board_target=board_target,
        model=model,
        soc=soc,
        arch=arch,
        asic=asic,
        control_board=control_board,
        dtb=dtb,
        platform_hex=platform_hex,
        haystack=_lower_join(
            board_target, board_family, model, soc, arch, asic,
            control_board, dtb, platform_hex, markers_txt, str(d.get("text") or ""),
        ),
    )


def _signals_from_device_profile(p: Any) -> Am3amlSignals:
    extra = getattr(p, "gather_extra", ()) or ()
    extra_txt = " ".join(str(x) for x in extra)
    try:
        gathered = p.gather_stdout()
    except Exception:  # pragma: no cover - defensive; gather_stdout is pure
        gathered = ""
    board_target = getattr(p, "board_target", "") or ""
    board_family = getattr(p, "board_family", "") or ""
    model = getattr(p, "model", "") or ""
    soc = getattr(p, "soc", "") or ""
    arch = getattr(p, "arch", "") or ""
    asic = getattr(p, "asic", "") or ""
    return Am3amlSignals(
        source_kind="device_profile",
        board_family=board_family,
        board_target=board_target,
        model=model,
        soc=soc,
        arch=arch,
        asic=asic,
        control_board=_control_board_from_text(extra_txt + " " + gathered),
        dtb=_dtb_from_text(extra_txt + " " + gathered),
        platform_hex=_platform_hex_from_text(extra_txt + " " + gathered),
        haystack=_lower_join(board_target, board_family, model, soc, arch, asic, gathered, extra_txt),
    )


def _signals_from_miner_state(state: Any) -> Am3amlSignals:
    # Reuse the authoritative preflight family classifier; resolve the exact AXG
    # target ourselves (preflight has no S19K/S19XP amlogic target branch).
    from dcent_toolbox.core.preflight import detect_board_family

    try:
        board_family = detect_board_family(state)
    except Exception:  # pragma: no cover - defensive
        board_family = getattr(state, "soc", "") or ""
    model = (
        getattr(state, "model", "")
        or getattr(state, "bosminer_detected_model", "")
        or getattr(state, "bosminer_toml_model", "")
        or ""
    )
    soc = getattr(state, "soc", "") or ""
    arch = getattr(state, "arch", "") or ""
    hwid = getattr(state, "hwid", "") or ""
    kernel = getattr(state, "kernel_version", "") or ""
    mtd = " ".join(getattr(state, "mtd_lines", []) or [])
    eeprom = " ".join(
        f"{k}={v}" for k, v in (getattr(state, "eeprom_probe", {}) or {}).items()
    )
    combined = " ".join([model, soc, arch, hwid, kernel, mtd, eeprom])
    return Am3amlSignals(
        source_kind="miner_state",
        board_family=board_family,
        board_target="",  # resolved from tokens by the classifier
        model=model,
        soc=soc,
        arch=arch,
        control_board=_control_board_from_text(combined),
        dtb=_dtb_from_text(combined),
        platform_hex=_platform_hex_from_text(combined),
        haystack=_lower_join(board_family, model, soc, arch, hwid, kernel, mtd, eeprom),
    )


def _signals_from_miner(miner: Any) -> Am3amlSignals:
    plat = getattr(miner, "platform", None)
    board_family = getattr(plat, "board_family", "") or ""
    board_target = getattr(plat, "board_target", "") or ""
    asic = getattr(plat, "asic", "") or ""
    evidence = " ".join(str(e) for e in (getattr(plat, "evidence", []) or []))
    caps = " ".join(str(c) for c in (getattr(plat, "capabilities", []) or []))
    model = getattr(miner, "model", "") or ""
    combined = " ".join([evidence, caps])
    return Am3amlSignals(
        source_kind="miner",
        board_family=board_family,
        board_target=board_target,
        model=model,
        soc="",
        arch="",
        asic=asic,
        control_board=_control_board_from_text(combined),
        dtb=_dtb_from_text(combined),
        platform_hex=_platform_hex_from_text(combined),
        haystack=_lower_join(board_family, board_target, model, asic, evidence, caps),
    )


def assert_s19k_bhb_sku_allowed(sku: str) -> None:
    """Refuse BHB68603 / non-allowlisted SKUs on the S19k path.

    Raises :class:`Am3amlGateError` when the SKU is explicitly refused.
    Umbrella ``BHB56xx`` alone is not positive identity (returns without
    raising but callers should still require BHB5690x for S19k admit).
    """
    from dcent_toolbox.core.s19k_honesty import classify_bhb56_sku

    decision = classify_bhb56_sku(sku)
    if decision.get("refused"):
        raise Am3amlGateError(str(decision.get("reason") or "BHB SKU refused"))


def _control_board_from_text(text: str) -> str:
    return AM3AML_CONTROL_BOARD if "bhb56" in (text or "").lower() else ""


def _dtb_from_text(text: str) -> str:
    return AM3AML_DTB if "axg_s400" in (text or "").lower() else ""


def _platform_hex_from_text(text: str) -> str:
    return AM3AML_PLATFORM_HEX if AM3AML_PLATFORM_HEX in (text or "").lower() else ""


# ── Classification (positive-ID or refuse) ──────────────────────────────────
def _axg_target_from_text(text: str) -> str:
    """Return the canonical amlogic-* board_target for the first AXG SKU token."""
    low = (text or "").lower()
    for token, target in _AXG_MODEL_MAP:
        if token in low:
            return target
    return ""


def _axg_markers(signals: Am3amlSignals) -> tuple[str, ...]:
    low = signals.haystack
    found = [m for m in _AXG_HW_MARKERS if m in low]
    if signals.control_board and "bhb56" in signals.control_board.lower():
        found.append("bhb56")
    if signals.dtb and "axg_s400" in signals.dtb.lower():
        found.append("axg_s400")
    if signals.platform_hex and AM3AML_PLATFORM_HEX in signals.platform_hex.lower():
        found.append(AM3AML_PLATFORM_HEX)
    # Deduplicate while preserving order.
    return tuple(dict.fromkeys(found))


def _looks_amlogic(signals: Am3amlSignals) -> bool:
    if resolve_board_family(signals.board_family or "") == AM3AML_BOARD_FAMILY:
        return True
    low = signals.haystack
    return any(tok in low for tok in _AMLOGIC_TOKENS)


def classify_am3aml_board(source: Any) -> Am3amlClassification:
    """Classify whether ``source`` is a supported Amlogic-AXG am3-aml board.

    Positive identification requires the board to (a) look amlogic-class AND
    (b) resolve to a BHB56xx AXG SKU in
    :data:`~dcent_toolbox.core.board_catalog.AMLOGIC_AXG_BOARD_TARGETS`. Neither
    condition alone is enough — an amlogic board with no resolvable supported SKU
    is ``is_amlogic_axg=True`` but ``supported=False`` (still refused by the gate).
    """
    signals = collect_am3aml_signals(source)
    is_amlogic = _looks_amlogic(signals)
    markers = _axg_markers(signals)
    has_marker = bool(markers)

    declared = signals.board_target.strip().lower()
    model_target = _axg_target_from_text(signals.haystack)

    resolved = ""
    target_signals: list[str] = []
    if is_amlogic_axg_board_target(declared):
        resolved = declared
        target_signals.append("declared-board-target")
    if is_amlogic_axg_board_target(model_target):
        if not resolved:
            resolved = model_target
        target_signals.append("model-token")

    supported = is_amlogic and bool(resolved)
    is_axg = is_amlogic and (bool(resolved) or has_marker)

    corroboration = len(target_signals) + (1 if has_marker else 0)
    if supported and corroboration >= 2:
        confidence = "high"
    elif supported:
        confidence = "medium"
    elif is_axg:
        confidence = "low"
    else:
        confidence = "none"

    # Choose the reported board_target: the resolved supported SKU when we have
    # one; otherwise the declared amlogic target (may be unsupported) or "".
    if resolved:
        board_target = resolved
    elif is_amlogic and declared:
        board_target = declared
    else:
        board_target = ""

    asic = signals.asic or (resolve_asic_for_target(board_target) if board_target else "")
    control_board = AM3AML_CONTROL_BOARD if is_axg else (signals.control_board or "")

    evidence: list[str] = []
    if resolve_board_family(signals.board_family or "") == AM3AML_BOARD_FAMILY:
        evidence.append(f"board-family={signals.board_family}")
    elif is_amlogic:
        evidence.append("amlogic-token")
    evidence.extend(target_signals)
    evidence.extend(f"marker:{m}" for m in markers)
    if signals.model:
        evidence.append(f"model={signals.model}")

    return Am3amlClassification(
        is_amlogic_axg=is_axg,
        supported=supported,
        board_target=board_target,
        model=signals.model,
        control_board=control_board,
        asic=asic,
        confidence=confidence,
        evidence=tuple(evidence),
        signals=signals,
    )


# ── Route selection ─────────────────────────────────────────────────────────
def select_am3aml_route(
    *,
    operator_has_ssh: bool = False,
    uboot_usb_switch_available: bool = False,
) -> Am3amlRoute:
    """Pick the route for a positively-identified am3-aml board (data-driven).

    Defaults to the preferred **vendor-SD-recovery** route (rank 1). An operator
    who already holds a shell on a serviceable unit gets the direct SSH route
    (rank 2); a post-2025 board whose SD recovery does not apply and that exposes
    the ``bitmain_usb_switch`` U-Boot option gets that fallback (rank 3).
    """
    if operator_has_ssh:
        return ROUTE_OPERATOR_SSH
    if uboot_usb_switch_available:
        return ROUTE_UBOOT_USB_SWITCH
    return ROUTE_VENDOR_SD_RECOVERY


def _requested_image_target(requested_image_model: str) -> str:
    s = (requested_image_model or "").strip().lower()
    if not s:
        return ""
    if is_amlogic_axg_board_target(s):
        return s
    return _axg_target_from_text(s)


def _refusal_reason(cls: Am3amlClassification) -> str:
    if not cls.is_amlogic_axg:
        fam = cls.signals.board_family or "unknown"
        return (
            "not an Amlogic-AXG (am3-aml) board -- refusing fail-closed "
            f"(board_family={fam!r}, no AXG/BHB56xx signal). This gate only "
            "authorizes Amlogic-AXG amlogic-* SKUs (S19k Pro = BM1366 NoPic BHB5690x; S21 routes stay separate)."
        )
    return (
        "Amlogic-AXG signal present but no supported BHB56xx SKU "
        "(S19 XP / S19K Pro BM1366 NoPic / S21 — distinct SKUs) could be positively identified -- refusing "
        "fail-closed. Read the board/EEPROM ID and re-run before any install."
    )


# ── Top-level planner + gate ────────────────────────────────────────────────
def plan_am3aml_install(
    source: Any,
    *,
    requested_image_model: Optional[str] = None,
    operator_has_ssh: bool = False,
    uboot_usb_switch_available: bool = False,
) -> Am3amlRoutePlan:
    """Detect the board, pick the route, and gate — fail-closed. No device contact.

    Returns an :class:`Am3amlRoutePlan`. When the board is not a positively
    identified supported Amlogic-AXG SKU the plan is a **refusal**
    (``refused=True``, ``route=None``, a BLOCKER finding). When it IS identified,
    the preferred route is selected and a model-match guard runs: a
    ``requested_image_model`` that resolves to a different SKU (e.g. an S19-XP
    image against an S19K board) adds a **BLOCKER** (PLAN-C §5).
    """
    cls = classify_am3aml_board(source)

    if not cls.supported:
        blocker = PreflightCheck(
            Severity.BLOCKER,
            "am3aml-board-id-refused",
            _refusal_reason(cls),
        )
        return Am3amlRoutePlan(
            identified=False,
            refused=True,
            classification=cls,
            route=None,
            blockers=(blocker,),
        )

    route = select_am3aml_route(
        operator_has_ssh=operator_has_ssh,
        uboot_usb_switch_available=uboot_usb_switch_available,
    )

    blockers: list[PreflightCheck] = []
    warnings: list[PreflightCheck] = []
    info: list[PreflightCheck] = [
        PreflightCheck(
            Severity.INFO,
            "am3aml-board-id",
            f"identified {cls.board_target} ({cls.model or 'model n/a'}), "
            f"control board {cls.control_board}, confidence {cls.confidence}; "
            f"route {route.route_id} (rank {route.rank}).",
        )
    ]

    # Model-match guard (PLAN-C §5): block a model-mismatched recovery image.
    if requested_image_model:
        req_target = _requested_image_target(requested_image_model)
        if not req_target:
            warnings.append(
                PreflightCheck(
                    Severity.WARNING,
                    "am3aml-image-model-unresolved",
                    f"could not resolve requested image model "
                    f"{requested_image_model!r} to a supported Amlogic-AXG SKU; "
                    f"confirm it matches {cls.board_target} before flashing.",
                )
            )
        elif req_target != cls.board_target:
            blockers.append(
                PreflightCheck(
                    Severity.BLOCKER,
                    "am3aml-model-mismatch",
                    f"requested image model {requested_image_model!r} resolves to "
                    f"{req_target} but the board is {cls.board_target}; flash a "
                    "model-matched image. An S19-XP payload boots+burns on the "
                    "same AXG SoC, but its kernel/DTB/hashboard config will not "
                    "match a different rev.",
                )
            )
        else:
            info.append(
                PreflightCheck(
                    Severity.INFO,
                    "am3aml-model-match",
                    f"requested image model matches detected board {cls.board_target}.",
                )
            )

    return Am3amlRoutePlan(
        identified=True,
        refused=False,
        classification=cls,
        route=route,
        blockers=tuple(blockers),
        warnings=tuple(warnings),
        info=tuple(info),
    )


def require_supported_am3aml_board(source: Any, **kwargs: Any) -> Am3amlRoutePlan:
    """Plan the install and raise :class:`Am3amlGateError` unless it can proceed.

    Thin fail-closed wrapper over :func:`plan_am3aml_install` for callers that
    want an exception (not a soft return) on refusal or a blocking model
    mismatch.
    """
    return plan_am3aml_install(source, **kwargs).raise_for_gate()


# ── Post-2025 AML USB download-mode unlock (route 3) ─────────────────────────
def plan_uboot_usb_switch_unlock(
    source: Any,
    *,
    requested_image_model: Optional[str] = None,
) -> dict:
    """Plan the ``bitmain_usb_switch=1`` USB-download-mode unlock for a post-2025
    AML board — a command/runbook builder that contacts **no** device.

    For later locked Amlogic boards whose stock SD-recovery handler is disabled
    (the vendor SD image no longer boots), Bitmain's own U-Boot exposes a
    ``bitmain_usb_switch`` env var that boots the board into Amlogic USB download
    mode, letting the operator re-image over micro-USB with the Amlogic USB
    Burning Tool. This is a **vendor boot-mode toggle**, not an unlock.

    Fail-closed + verify-first: it reuses the board-ID gate
    (:func:`plan_am3aml_install`) — an un-identified board is refused. Because the
    method is **UNVERIFIED on D-Central's fleet** (provenance: third-party
    OSINT, internal RE record 2026-07-16),
    the returned plan is a runbook the operator executes by hand, gated on first
    confirming the env var exists on the specific U-Boot build. Nothing here sets
    the env var, reboots, or flashes; ``device_contact`` is always ``"none"`` and
    this route is preferred only *after* the vendor-SD-recovery route is proven
    inapplicable (it stays rank 3). Pairs with the existing
    ``locked_install.amlogic_otg_unlock`` USB-OTG driver.
    """
    plan = plan_am3aml_install(
        source,
        requested_image_model=requested_image_model,
        operator_has_ssh=False,
        uboot_usb_switch_available=True,
    )

    result: dict[str, Any] = {
        "method": "am3aml-uboot-usb-switch",
        "env_var": UBOOT_USB_SWITCH_ENV,
        "device_contact": "none",
        "verified_on_fleet": False,  # OSINT-sourced; verify before relying on it
        "route": ROUTE_UBOOT_USB_SWITCH.to_dict(),
        "plan": plan.to_dict(),
        "ok_to_proceed": False,  # set True only when identified AND verified below
        "runbook": [],
        "gates": [],
    }

    # Fail-closed on board-ID (mirror the gate; never emit steps for an
    # un-identified / unsupported board).
    if not plan.ok_to_proceed:
        result["gates"].append(
            "BLOCKER: am3-aml board not positively identified as a supported "
            "Amlogic-AXG (BHB56xx) board -- refusing fail-closed. Read the "
            "board/EEPROM ID and re-run before any USB-switch unlock."
        )
        return result

    # Verify-first gates (route 3 preconditions) — the operator confirms these
    # out-of-band; the planner cannot and does not check them live.
    result["gates"] = [
        "VERIFY: this is a post-2025 board whose stock SD-recovery is disabled "
        "(otherwise prefer the safer rank-1 vendor-SD-recovery route).",
        f"VERIFY: the U-Boot build exposes the {UBOOT_USB_SWITCH_ENV!r} env var "
        "(read it first; if absent, fall back to vendor SD recovery / "
        "locked_install.amlogic_otg_unlock).",
        "VERIFY: a full backup (eMMC image + board/EEPROM ID) is captured "
        "(enforced by Milestone C2 before any write).",
        "VERIFY: a model-matched pre-lock signed Bitmain image is staged.",
    ]
    result["ok_to_proceed"] = True
    result["runbook"] = [
        f"1. Confirm board identity ({plan.classification.board_target}) and that "
        "SD recovery does not boot on this rev.",
        f"2. From the U-Boot console (or fw_setenv over an existing shell), set "
        f"`setenv {UBOOT_USB_SWITCH_ENV} 1; saveenv` -- boots to Amlogic USB "
        "download mode. (Vendor toggle; reversible by clearing the var.)",
        "3. Power-cycle; the board enumerates as an Amlogic USB download device "
        "over micro-USB.",
        "4. Run the Amlogic USB Burning Tool with the model-matched pre-lock "
        "signed image to re-image below the lock cutover.",
        "5. Chain into the safe DCENT_OS install (signature-checked, fw_setenv "
        "slot-flip, backup-first, A/B rollback -- Milestone C4). NEVER raw-dd "
        "/dev/nand_env.",
        f"6. Clear the toggle when done (`setenv {UBOOT_USB_SWITCH_ENV} 0; saveenv`).",
    ]
    return result


# ── Later-milestone stubs (PLAN-C C2-C4; NOT implemented in C1) ──────────────
def enforce_backup_first(*_args: Any, **_kwargs: Any) -> None:
    """STUB — PLAN-C Milestone C2 (backup-first enforcement). Not implemented in C1."""
    raise NotImplementedError(
        "PLAN-C Milestone C2 (backup-first enforcement) is not implemented in C1 "
        "(detection + board-ID gate only). Wire the verified-backup gate via "
        "core.flash_readiness / unlocks.firmware_backup before enabling install."
    )


def prepare_vendor_sd_recovery(source, output=None, *, confirmed: bool = False,
                               vendor_source=None) -> dict:
    """Verify/materialize exact Bitmain vendor burn inputs on the host.

    Archive completeness is separate from physical model qualification. This
    function never selects a card, flashes NAND, executes vendor code or reboots.
    Optional vendor_source selects an exact archive from the literal AML host profiles;
    its output stays pending until a separate independent readback succeeds.
    """
    from pathlib import Path
    if vendor_source is not None:
        from dcent_toolbox.core.amlogic_resolved_sd_inputs import (
            _plan_profiled_sd_sources, _prepare_profiled_sd_inputs,
        )
        if output is None:
            return _plan_profiled_sd_sources(Path(vendor_source), Path(source))
        return _prepare_profiled_sd_inputs(Path(vendor_source), Path(source), Path(output), confirmed=confirmed)
    from dcent_toolbox.core.amlogic_stock_sd import (
        analyze_amlogic_stock_sd, materialize_amlogic_stock_sd,
    )
    if output is None:
        return analyze_amlogic_stock_sd(Path(source))
    return materialize_amlogic_stock_sd(Path(source), Path(output), confirmed=confirmed)


def install_dcentos_am3aml(*_args: Any, **_kwargs: Any) -> None:
    """STUB — PLAN-C Milestone C4 (signature-checked fw_setenv install + A/B). Not in C1."""
    raise NotImplementedError(
        "PLAN-C Milestone C4 (signature-checked install + fw_setenv slot flip + "
        "A/B rollback) is not implemented in C1 (detection + board-ID gate only). "
        "This gate performs NO install/flash/write."
    )
