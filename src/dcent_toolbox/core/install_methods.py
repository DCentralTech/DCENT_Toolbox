# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-(model × control-board × install-method) classification — one source.

The public beta ships three install-method groups, and the honest truth is
different for each one on each board:

* **Network install (OTA/SSH)** — ``dcent install`` / ``dcent ota update-fleet``
  drive it over the LAN. For Antminer this is SSH + on-device A/B sysupgrade
  (``fw_setenv`` slot-swap); for ESP/Bitaxe it is HTTP OTA. It is the SIMPLEST
  experience and the preferred path when the unit is reachable and supported.
* **SD card** — the recovery/install fallback custom-firmware users already
  understand (boot-only "try" for S9, complete+signed image for AM2).
* **UART rescue** — the advanced/recovery path: a D-Central USB-to-UART cable +
  the resident U-Boot console (see :mod:`dcent_toolbox.locked_install.uboot_console`).

A model can be driver-ready yet not install-ready; a board can be SD-ready yet
not Toolbox-ready; a method can be safe to detect+plan yet unsafe to write. This
module is the **machine-readable twin** of
internal development notes so the docs,
the honesty CI guard, and the user-facing installer read ONE table and cannot
drift.

Provenance: every classification below is taken from that matrix (which is
itself sourced from ``installer.iter_install_support_facts``, the CE-410 SD
signing gate, the CE-026 nandsim gate, and the signed artifacts under
dcentos/output/beta-xil-20260617/). No pairing is invented — an
unlisted ``(board_target, method)`` falls through to a FAIL-CLOSED default that
is never "Supported".

Pure module: no I/O, no device contact. Host-testable
(``tests/test_install_methods.py``).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from dcent_toolbox.core.board_catalog import lookup_board


__all__ = [
    "InstallMethod",
    "MethodClass",
    "MethodClassification",
    "classify",
    "classifications_for",
    "user_confidence_label",
    "human_board_label",
    "recommended_method",
    "uart_board_class_token",
    "iter_classifications",
    "FORBIDDEN_GENERIC_CLAIMS",
]


class InstallMethod(str, Enum):
    """The three user-facing install-method groups."""

    NETWORK_OTA = "network-ota"   # Toolbox LAN install (SSH A/B sysupgrade or HTTP OTA)
    SD_CARD = "sd-card"           # bootable / signed SD image
    UART_RESCUE = "uart-rescue"   # D-Central USB-to-UART cable + U-Boot console

    @property
    def display(self) -> str:
        return {
            InstallMethod.NETWORK_OTA: "Network install (OTA/SSH)",
            InstallMethod.SD_CARD: "SD card",
            InstallMethod.UART_RESCUE: "UART rescue (advanced)",
        }[self]


class MethodClass(str, Enum):
    """Release classification vocabulary (value == the exact matrix label).

    ``NOT_APPLICABLE`` is added on top of the requested set for boards where a
    method is *structurally impossible* (e.g. Amlogic / CV1835 BootROM is
    eMMC-first — there is no SD install path and never will be). Saying
    "Not Applicable" is more honest than "Not Yet Mapped" (which implies we
    just haven't figured it out).
    """

    PUBLIC_BETA_SUPPORTED = "Public Beta Supported"
    PUBLIC_BETA_EXPERIMENTAL = "Public Beta Experimental"
    DEVELOPER_PREVIEW = "Developer Preview"
    DETECT_ONLY = "Detect-Only"
    DRY_RUN_ONLY = "Dry-Run-Only"
    BLOCKED_MISSING_ARTIFACT = "Blocked by Missing Signed Artifact"
    HIDDEN_BEHIND_FLAG = "Hidden Behind Flag"
    DO_NOT_SHIP = "Do Not Ship Due to Safety Risk"
    NOT_APPLICABLE = "Not Applicable (method impossible for this board)"
    UNKNOWN = "Unknown"
    NOT_YET_MAPPED = "Not Yet Mapped"


# Which classes are safe to *recommend* to a non-expert as a primary path.
_RECOMMENDABLE: frozenset[MethodClass] = frozenset({
    MethodClass.PUBLIC_BETA_SUPPORTED,
})

# Plain-language confidence label shown to the user (never developer jargon).
_CONFIDENCE_LABEL: dict[MethodClass, str] = {
    MethodClass.PUBLIC_BETA_SUPPORTED: "Recommended",
    MethodClass.PUBLIC_BETA_EXPERIMENTAL: "Experimental",
    MethodClass.DEVELOPER_PREVIEW: "Recovery / advanced only",
    MethodClass.DRY_RUN_ONLY: "Recovery / advanced only",
    MethodClass.DETECT_ONLY: "Not supported yet",
    MethodClass.BLOCKED_MISSING_ARTIFACT: "Not supported yet",
    MethodClass.HIDDEN_BEHIND_FLAG: "Not supported yet",
    MethodClass.DO_NOT_SHIP: "Not supported — unsafe",
    MethodClass.NOT_APPLICABLE: "Not available for this board",
    MethodClass.UNKNOWN: "Not supported yet",
    MethodClass.NOT_YET_MAPPED: "Not supported yet",
}


def user_confidence_label(klass: MethodClass) -> str:
    """Map a :class:`MethodClass` to the plain-language installer label."""
    return _CONFIDENCE_LABEL.get(klass, "Not supported yet")


@dataclass(frozen=True)
class MethodClassification:
    """One ``(board_target, method)`` classification cell."""

    board_target: str
    method: InstallMethod
    klass: MethodClass
    reason: str            # one-line, plain language, shown to the user
    recommended: bool = False

    @property
    def confidence_label(self) -> str:
        return user_confidence_label(self.klass)

    def to_dict(self) -> dict:
        return {
            "board_target": self.board_target,
            "method": self.method.value,
            "method_display": self.method.display,
            "classification": self.klass.value,
            "confidence_label": self.confidence_label,
            "reason": self.reason,
            "recommended": self.recommended,
        }


# Convenience constructors keep the big table below readable.
def _c(target, method, klass, reason, recommended=False):
    return MethodClassification(target, method, klass, reason, recommended)


N = InstallMethod.NETWORK_OTA
S = InstallMethod.SD_CARD
U = InstallMethod.UART_RESCUE

# ── The authoritative table (board_target, method) → classification ──────────
# Sourced verbatim from INSTALL_PATH_MATRIX.md. Keep the two in sync; the
# honesty CI guard + tests assert every installable Antminer target has a row.
_ROWS: tuple[MethodClassification, ...] = (
    # ── S9 × AM1 (Xilinx Zynq AM1) — beta anchor ─────────────────────────────
    _c("am1-s9", N, MethodClass.PUBLIC_BETA_SUPPORTED,
       "Install over the network from the Toolbox. Proven offline (CE-026 "
       "nandsim + S9 first-install); witnessed live capstone still pending.",
       recommended=True),
    _c("am1-s9", S, MethodClass.PUBLIC_BETA_SUPPORTED,
       "Boot DCENT_OS from an SD card to try it (nothing is written to the "
       "miner). Keep the card inserted. SD-to-NAND install is operator-gated.",
       recommended=True),
    _c("am1-s9", U, MethodClass.DEVELOPER_PREVIEW,
       "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only."),

    # ── S19j Pro × AM2 (Xilinx Zynq AM2) — beta anchor ──────────────────────
    _c("am2-s19jpro-zynq", N, MethodClass.PUBLIC_BETA_EXPERIMENTAL,
       "Network install ships with warnings: requires a full NAND backup and a "
       "recovery cable first; live install is gated on a clean unit."),
    _c("am2-s19jpro-zynq", S, MethodClass.PUBLIC_BETA_EXPERIMENTAL,
       "A complete, signed SD image exists but cold-boot is not yet witnessed. "
       "Keep a recovery path ready."),
    _c("am2-s19jpro-zynq", U, MethodClass.DEVELOPER_PREVIEW,
       "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only."),

    # ── S19 / S19 Pro × AM2 ──────────────────────────────────────────────────
    _c("am2-s19pro", N, MethodClass.HIDDEN_BEHIND_FLAG,
       "Runtime is experimental; there is no public signed install package yet, "
       "so network install stays behind a lab flag."),
    _c("am2-s19pro", S, MethodClass.DEVELOPER_PREVIEW,
       "Lab-only SD image builder; no witnessed boot. Recovery / advanced only."),
    _c("am2-s19pro", U, MethodClass.DEVELOPER_PREVIEW,
       "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only."),

    # ── S19 (base) × AM2 — MUST NOT inherit S19 Pro ─────────────────────────
    _c("am2-s19", N, MethodClass.DETECT_ONLY,
       "The Toolbox can detect this board but will not flash it. Fingerprint the "
       "exact unit first — it must not inherit the S19 Pro route."),
    _c("am2-s19", S, MethodClass.DETECT_ONLY,
       "No public SD product for the base S19. Detection only."),
    _c("am2-s19", U, MethodClass.DEVELOPER_PREVIEW,
       "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only."),

    # ── S17 / S17 Pro × AM2 ──────────────────────────────────────────────────
    _c("am2-s17", N, MethodClass.DRY_RUN_ONLY,
       "The Toolbox can detect and plan, but there is no customer-persistent "
       "install for S17 yet."),
    _c("am2-s17", S, MethodClass.DEVELOPER_PREVIEW,
       "Lab-only SD image. Recovery / advanced only."),
    _c("am2-s17", U, MethodClass.DEVELOPER_PREVIEW,
       "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only."),

    # ── S19j Pro × AM3-BB (AM335x BeagleBone) ───────────────────────────────
    _c("am3-bb-s19jpro", N, MethodClass.DETECT_ONLY,
       "Detect + SD-first plan only. There is no safe customer NAND-write path "
       "on the BeagleBone control board."),
    _c("am3-bb-s19jpro", S, MethodClass.DEVELOPER_PREVIEW,
       "SD image builder exists; live SD-first boot is deferred. Recovery / "
       "advanced only."),
    _c("am3-bb-s19jpro", U, MethodClass.DEVELOPER_PREVIEW,
       "UART U-Boot rescue is the natural recovery path for the deferred BB "
       "SD-first boot. Advanced only."),

    # ── S19j Pro × Amlogic ───────────────────────────────────────────────────
    _c("amlogic-s19j", N, MethodClass.HIDDEN_BEHIND_FLAG,
       "Amlogic runtime is lab-only (rootfs-window); no public signed package. "
       "Install stays behind a lab flag."),
    _c("amlogic-s19j", S, MethodClass.NOT_APPLICABLE,
       "Amlogic BootROM is eMMC-first — there is no SD install path for this "
       "control board."),
    _c("amlogic-s19j", U, MethodClass.NOT_YET_MAPPED,
       "Amlogic uses USB-OTG recovery, not a U-Boot UART console. Not mapped to "
       "the UART rescue path."),

    # ── S19k Pro / S19 XP × Amlogic (lab unit evidence-gap lives here) ────────────
    _c("amlogic-s19k", N, MethodClass.HIDDEN_BEHIND_FLAG,
       "Lab-only; the known lab unit stock unit is an evidence-gap brick-guard "
       "target. Install stays behind a lab flag."),
    _c("amlogic-s19k", S, MethodClass.NOT_APPLICABLE,
       "Amlogic BootROM is eMMC-first — no SD install path."),
    _c("amlogic-s19k", U, MethodClass.NOT_YET_MAPPED,
       "Amlogic uses USB-OTG recovery, not a U-Boot UART console."),

    # ── S21 family × Amlogic ─────────────────────────────────────────────────
    _c("amlogic-s21", N, MethodClass.HIDDEN_BEHIND_FLAG,
       "S21 runtime shares overlays but there is no public signed package. "
       "Install stays behind a lab flag."),
    _c("amlogic-s21", S, MethodClass.NOT_APPLICABLE,
       "Amlogic BootROM is eMMC-first — no SD install path."),
    _c("amlogic-s21", U, MethodClass.NOT_YET_MAPPED,
       "Amlogic uses USB-OTG recovery, not a U-Boot UART console."),

    # ── S19j Pro × CV1835 (Cvitek) ───────────────────────────────────────────
    _c("cv1835-s19jpro", N, MethodClass.BLOCKED_MISSING_ARTIFACT,
       "Detect only. There is no retained signed CV1835 eMMC package, so "
       "install is blocked on a missing signed artifact."),
    _c("cv1835-s19jpro", S, MethodClass.NOT_APPLICABLE,
       "CV1835 BootROM is eMMC-first — SD install is structurally impossible."),
    _c("cv1835-s19jpro", U, MethodClass.NOT_YET_MAPPED,
       "No bench CV1835 unit yet; UART path not mapped."),

    # ── S11 / S15 × AM1-class scaffold ───────────────────────────────────────
    _c("am1-s11", N, MethodClass.DETECT_ONLY,
       "Scaffold only — detection with an evidence-gap signpost, no flash."),
    _c("am1-s11", S, MethodClass.DETECT_ONLY, "No SD product. Detection only."),
    _c("am1-s11", U, MethodClass.NOT_YET_MAPPED,
       "Board datums not captured; UART path not mapped."),
    _c("am1-s15", N, MethodClass.DETECT_ONLY,
       "Scaffold / not implemented — detection only, no flash."),
    _c("am1-s15", S, MethodClass.DETECT_ONLY, "No SD product. Detection only."),
    _c("am1-s15", U, MethodClass.NOT_YET_MAPPED,
       "Board datums not captured; UART path not mapped."),

    # ── S23 — future, not mining-capable ─────────────────────────────────────
    _c("future-s23", N, MethodClass.HIDDEN_BEHIND_FLAG,
       "S23 is not mining-capable yet and has no artifact. Do not flash."),
    _c("future-s23", S, MethodClass.BLOCKED_MISSING_ARTIFACT,
       "No S23 image exists. Do not flash."),
    _c("future-s23", U, MethodClass.NOT_YET_MAPPED,
       "S23 UART path not mapped. Do not flash."),
)

_BY_KEY: dict[tuple[str, InstallMethod], MethodClassification] = {
    (row.board_target, row.method): row for row in _ROWS
}


def iter_classifications() -> tuple[MethodClassification, ...]:
    """Every explicit classification row (the machine twin of the matrix)."""
    return _ROWS


def classify(board_target: str, method: InstallMethod) -> MethodClassification:
    """Return the classification for ``(board_target, method)``.

    FAIL-CLOSED: an unlisted pairing returns a conservative default that is
    never "Supported" — Detect-Only for a known installable target's network
    method, otherwise Not-Yet-Mapped. This guarantees no board can be silently
    treated as install-ready just because it is missing from the table.
    """
    target = (board_target or "").strip()
    hit = _BY_KEY.get((target, method))
    if hit is not None:
        return hit

    descriptor = lookup_board(target)
    if descriptor is None:
        return _c(target or "unknown", method, MethodClass.NOT_YET_MAPPED,
                  "This board is not in the install matrix yet.")
    if descriptor.installable and method is InstallMethod.NETWORK_OTA:
        return _c(target, method, MethodClass.DETECT_ONLY,
                  "The Toolbox can detect this board but has no verified install "
                  "route for it yet.")
    return _c(target, method, MethodClass.NOT_YET_MAPPED,
              "This install method is not mapped for this board yet.")


def classifications_for(board_target: str) -> dict[InstallMethod, MethodClassification]:
    """All three method classifications for ``board_target``."""
    return {m: classify(board_target, m) for m in InstallMethod}


def recommended_method(
    board_target: str, network_reachable: bool = True
) -> Optional[InstallMethod]:
    """Pick the method to steer a non-expert toward, honestly.

    Preference order matches the product intent: network (simplest) when
    reachable + supported → else SD card (recovery/install fallback) → else UART
    rescue (advanced). Returns ``None`` when no method is even Experimental
    (i.e. the honest answer is "not supported yet").
    """
    net = classify(board_target, InstallMethod.NETWORK_OTA)
    if network_reachable and net.klass is MethodClass.PUBLIC_BETA_SUPPORTED:
        return InstallMethod.NETWORK_OTA

    sd = classify(board_target, InstallMethod.SD_CARD)
    if sd.klass in (MethodClass.PUBLIC_BETA_SUPPORTED,
                    MethodClass.PUBLIC_BETA_EXPERIMENTAL):
        return InstallMethod.SD_CARD

    # Network experimental (needs recovery gear) ranks below a usable SD image
    # but above nothing.
    if network_reachable and net.klass is MethodClass.PUBLIC_BETA_EXPERIMENTAL:
        return InstallMethod.NETWORK_OTA

    uart = classify(board_target, InstallMethod.UART_RESCUE)
    if uart.klass is MethodClass.DEVELOPER_PREVIEW:
        return InstallMethod.UART_RESCUE
    return None


# ── Plain-language board label ───────────────────────────────────────────────
# Friendly model name per beta-relevant target (avoids the per-generation
# representative_models lists, which are ambiguous across a whole generation).
_FRIENDLY_MODEL: dict[str, str] = {
    "am1-s9": "Antminer S9",
    "am1-s11": "Antminer S11",
    "am1-s15": "Antminer S15",
    "am2-s17": "Antminer S17",
    "am2-s19": "Antminer S19",
    "am2-s19pro": "Antminer S19 Pro",
    "am2-s19jpro-zynq": "Antminer S19j Pro",
    "am3-bb-s19jpro": "Antminer S19j Pro",
    "amlogic-s19j": "Antminer S19j Pro",
    "amlogic-s19k": "Antminer S19k Pro",
    "amlogic-s21": "Antminer S21",
    "cv1835-s19jpro": "Antminer S19j Pro",
    "future-s23": "Antminer S23",
}

_FRIENDLY_CONTROL_BOARD: dict[str, str] = {
    "am1": "Xilinx",
    "am2": "Xilinx",
    "am3-bb": "BeagleBone",
    "amlogic": "Amlogic",
    "cv1835": "CVitek",
    "bcb100": "BCB100",
    "esp32-s3": "ESP32",
    "future": "next-gen",
}


def human_board_label(board_target: str) -> str:
    """Plain-language label, e.g. ``"Antminer S9 · Xilinx control board"``.

    Never returns developer jargon. Falls back to the target string itself when
    the board is unknown so the user still sees SOMETHING truthful.
    """
    target = (board_target or "").strip()
    model = _FRIENDLY_MODEL.get(target)
    descriptor = lookup_board(target)
    if model is None and descriptor is not None and descriptor.representative_models:
        model = descriptor.representative_models[0]
    if model is None:
        model = target or "Unknown miner"

    family = descriptor.board_family if descriptor is not None else ""
    control = _FRIENDLY_CONTROL_BOARD.get(family)
    if control:
        return f"{model} · {control} control board"
    return model


# ── UART board-class mapping ─────────────────────────────────────────────────
# Maps a board_target to the UartBoardClass token used by
# locked_install.uboot_console (values kept as strings so this module stays
# import-cheap and does not pull in pyserial-adjacent code). Only the three
# U-Boot-console control boards resolve; Amlogic/CV1835 return None (they use
# USB-OTG / eMMC recovery, not a serial U-Boot console).
def uart_board_class_token(board_target: str) -> Optional[str]:
    """Return the ``UartBoardClass`` value string for a target, or ``None``."""
    target = (board_target or "").strip()
    if target.startswith("am3-bb"):
        return "am335x_bb18"
    if target.startswith("am1"):
        return "zynq_s9"
    if target.startswith("am2"):
        return "zynq_s17"
    return None


# ── Forbidden generic claims (read by the honesty CI guard) ──────────────────
# Phrases that overclaim install support without naming the exact model +
# control board + method. The honesty guard fails if any appear in user-facing
# docs/UI copy.
FORBIDDEN_GENERIC_CLAIMS: tuple[str, ...] = (
    "install works",
    "installation works",
    "sd install works for s19j pro",
    "sd card install works",
    "toolbox flashes s11",
    "toolbox flashes s15",
    "toolbox flashes s23",
    "any s19j pro",
    "works on all antminers",
    "works on any antminer",
    "one-click install for all",
)
