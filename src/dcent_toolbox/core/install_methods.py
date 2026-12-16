# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-(model × control-board × install-method) classification — one source.

The Toolbox exposes four install/recovery method groups, and the honest truth is
different for each one on each board:

* **Network install (OTA/SSH)** — ``dcent install`` / ``dcent ota update-fleet``
  drive it over the LAN. Exact Antminer routes use either guarded A/B
  sysupgrade or a bounded Amlogic rootfs window; ESP/Bitaxe uses HTTP OTA.
* **SD card** — the recovery/install fallback custom-firmware users already
  understand. S9 has a boot-only "try" route. Exact AM2 targets have guarded
  lab media builders/writers, but cold boot and pre-userspace safety remain
  unwitnessed, so the UI never recommends them.
* **USB-OTG recovery** — the operator-gated Amlogic signed-image recovery and
  unlock transport. It does not authorize DCENT payload substitution.
* **UART rescue** — the advanced/recovery path: a D-Central USB-to-UART cable +
  the resident U-Boot console (see :mod:`dcent_toolbox.locked_install.uboot_console`).

A model can be driver-ready yet not install-ready; a board can be SD-ready yet
not Toolbox-ready; a method can be safe to detect+plan yet unsafe to write. This
module consumes the versioned BoardDesc-generated hardware-enablement matrix
for every canonical target. Explicit rows below supply narrower UX wording and
recovery detail where the policy schema does not carry it. The markdown matrix
is a documentation view, not an authorization source.

No pairing is invented: unknown targets and unavailable policy fail closed,
and UART/recovery never inherits install authority from network or SD facets.
No device or network contact is performed.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import Optional

from dcent_toolbox.core.board_catalog import lookup_board
from dcent_toolbox.core.dcentos_install_matrix import (
    EnablementMatrixError,
    HardwareEnablementRow,
    load_enablement_matrix,
)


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
    "NATIVE_AM1_SD_TARGETS",
    "native_am1_sd_available",
]


class InstallMethod(str, Enum):
    """The user-facing install and recovery method groups."""

    NETWORK_OTA = "network-ota"  # Toolbox LAN install (SSH A/B sysupgrade or HTTP OTA)
    SD_CARD = "sd-card"  # bootable / signed SD image
    USB_OTG = "usb-otg"  # Amlogic signed recovery / unlock transport
    UART_RESCUE = "uart-rescue"  # D-Central USB-to-UART cable + U-Boot console

    @property
    def display(self) -> str:
        return {
            InstallMethod.NETWORK_OTA: "Network install (OTA/SSH)",
            InstallMethod.SD_CARD: "SD card",
            InstallMethod.USB_OTG: "USB-OTG recovery (advanced)",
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
_RECOMMENDABLE: frozenset[MethodClass] = frozenset(
    {
        MethodClass.PUBLIC_BETA_SUPPORTED,
    }
)

# Plain-language confidence label shown to the user (never developer jargon).
_CONFIDENCE_LABEL: dict[MethodClass, str] = {
    MethodClass.PUBLIC_BETA_SUPPORTED: "Recommended",
    MethodClass.PUBLIC_BETA_EXPERIMENTAL: "Experimental",
    MethodClass.DEVELOPER_PREVIEW: "Experimental",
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
    reason: str  # one-line, plain language, shown to the user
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
NATIVE_AM1_SD_TARGETS = frozenset({"am1-s9i", "am1-s9j", "am1-s9se", "am1-s9k", "am1-s15", "am1-t15"})


def native_am1_sd_available(target: str) -> bool:
    """An exact native consumer plus generated permission to write its card."""
    if target not in NATIVE_AM1_SD_TARGETS:
        return False
    try:
        policy = _policy_for_target(target)
    except EnablementMatrixError:
        return False
    return bool(policy and policy.external_media_mode == "boot_only"
                and policy.external_media_write_allowed
                and policy.external_media_authorization in {"lab_only", "public_beta"})

# ── Exact UX overrides (board_target, method) → classification ───────────────
# BoardDesc supplies authorization. These rows add executor/artifact readiness
# that the policy schema cannot express, and may only narrow that authority.
_ROWS: tuple[MethodClassification, ...] = (
    # ── S9 × AM1 (Xilinx Zynq AM1) — beta anchor ─────────────────────────────
    _c(
        "am1-s9",
        N,
        MethodClass.PUBLIC_BETA_SUPPORTED,
        "Install over the network from the Toolbox. Proven offline (CE-026 "
        "nandsim + S9 first-install); witnessed live capstone still pending.",
        recommended=True,
    ),
    _c(
        "am1-s9",
        S,
        MethodClass.PUBLIC_BETA_SUPPORTED,
        "Boot DCENT_OS from an SD card to try it (nothing is written to the "
        "miner). Keep the card inserted. SD-to-NAND install is operator-gated.",
        recommended=True,
    ),
    _c(
        "am1-s9",
        U,
        MethodClass.DEVELOPER_PREVIEW,
        "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only.",
    ),
    # ── S19j Pro × AM2 (Xilinx Zynq AM2) — beta anchor ──────────────────────
    _c(
        "am2-s19jpro-zynq",
        N,
        MethodClass.PUBLIC_BETA_EXPERIMENTAL,
        "Only the DCENT_OS-source A/B self-update lane is executable, with a "
        "full NAND backup and recovery staged. Vendor-firmware first install "
        "remains denied because its authenticated migration capsule is absent.",
    ),
    _c(
        "am2-s19jpro-zynq",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "BoardDesc authorizes guarded lab removable-media writing, but the exact "
        "pre-userspace boot chain and cold boot remain unwitnessed. Recovery / "
        "advanced only; this is not a public install recommendation.",
    ),
    _c(
        "am2-s19jpro-zynq",
        U,
        MethodClass.DEVELOPER_PREVIEW,
        "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only.",
    ),
    # ── S19 / S19 Pro × AM2 ──────────────────────────────────────────────────
    _c(
        "am2-s19pro",
        N,
        MethodClass.HIDDEN_BEHIND_FLAG,
        "Runtime is experimental; there is no public signed install package yet, "
        "so network install stays behind a lab flag.",
    ),
    _c(
        "am2-s19pro",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "Lab-only SD image builder; no witnessed boot. Recovery / advanced only.",
    ),
    _c(
        "am2-s19pro",
        U,
        MethodClass.DEVELOPER_PREVIEW,
        "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only.",
    ),
    # ── S19 (base) × AM2 — MUST NOT inherit S19 Pro ─────────────────────────
    _c(
        "am2-s19",
        N,
        MethodClass.DETECT_ONLY,
        "The Toolbox can detect this board but will not flash it. Fingerprint the "
        "exact unit first — it must not inherit the S19 Pro route.",
    ),
    _c(
        "am2-s19",
        S,
        MethodClass.DETECT_ONLY,
        "No public SD product for the base S19. Detection only.",
    ),
    _c(
        "am2-s19",
        U,
        MethodClass.DEVELOPER_PREVIEW,
        "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only.",
    ),
    # ── S17 / S17 Pro × AM2 ──────────────────────────────────────────────────
    _c(
        "am2-s17",
        N,
        MethodClass.DRY_RUN_ONLY,
        "The Toolbox can detect and plan, but there is no customer-persistent install for S17 yet.",
    ),
    _c("am2-s17", S, MethodClass.DEVELOPER_PREVIEW, "Lab-only SD image. Recovery / advanced only."),
    _c(
        "am2-s17",
        U,
        MethodClass.DEVELOPER_PREVIEW,
        "Advanced U-Boot serial rescue over a USB-to-UART cable. Recovery only.",
    ),
    _c(
        "am2-s17p",
        N,
        MethodClass.DRY_RUN_ONLY,
        "BoardDesc permits a lab update in principle, but the exact S17 Pro "
        "kernel and flashable sysupgrade package are absent. Runtime and "
        "dry-run planning only; no persistent network write is executable.",
    ),
    _c(
        "am2-s17p",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "The exact pinned-donor SD builder and guarded removable-media writer "
        "exist, but cold boot is unwitnessed and NAND installation is forbidden.",
    ),
    _c(
        "am2-s17p",
        U,
        MethodClass.NOT_YET_MAPPED,
        "No exact S17 Pro UART recovery procedure has been witnessed or mapped.",
    ),
    # ── S19j Pro × AM3-BB (AM335x BeagleBone) ───────────────────────────────
    _c(
        "am3-bb-s19jpro",
        N,
        MethodClass.DETECT_ONLY,
        "Detect + SD-first plan only. There is no safe customer NAND-write path "
        "on the BeagleBone control board.",
    ),
    _c(
        "am3-bb-s19jpro",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "SD image builder exists; live SD-first boot is deferred. Recovery / advanced only.",
    ),
    _c(
        "am3-bb-s19jpro",
        U,
        MethodClass.DEVELOPER_PREVIEW,
        "UART U-Boot rescue is the natural recovery path for the deferred BB "
        "SD-first boot. Advanced only.",
    ),
    # ── S19j Pro × Amlogic ───────────────────────────────────────────────────
    _c(
        "amlogic-s19j",
        N,
        MethodClass.HIDDEN_BEHIND_FLAG,
        "Amlogic runtime is lab-only (rootfs-window); no public signed package. "
        "Install stays behind a lab flag.",
    ),
    _c(
        "amlogic-s19j",
        S,
        MethodClass.NOT_APPLICABLE,
        "Amlogic BootROM is eMMC-first — there is no SD install path for this control board.",
    ),
    _c(
        "amlogic-s19j",
        U,
        MethodClass.NOT_YET_MAPPED,
        "Amlogic uses USB-OTG recovery, not a U-Boot UART console. Not mapped to "
        "the UART rescue path.",
    ),
    # ── S19k Pro / S19 XP × Amlogic (lab unit evidence-gap lives here) ────────────
    _c(
        "amlogic-s19k",
        N,
        MethodClass.HIDDEN_BEHIND_FLAG,
        "Lab tryable beta — not customer install / not stock. Dual-track: "
        "Track1 Braiins SSH tmp (tryable_beta) / Track2 Stock Bitmain "
        "first-install (planner, never stock_go). customer_writable=false; "
        "flash_allowed=false. S19k=BM1366 NoPic (not S21).",
    ),
    _c(
        "amlogic-s19k",
        S,
        MethodClass.NOT_APPLICABLE,
        "Amlogic BootROM is eMMC-first — no SD install path.",
    ),
    _c(
        "amlogic-s19k",
        U,
        MethodClass.NOT_YET_MAPPED,
        "Amlogic uses USB-OTG recovery, not a U-Boot UART console.",
    ),
    _c(
        "amlogic-s19xp",
        N,
        MethodClass.DETECT_ONLY,
        "The exact S19 XP Amlogic package is an offline engineering artifact only. "
        "Runtime staging and persistent installation are denied.",
    ),
    _c(
        "amlogic-s19xp",
        S,
        MethodClass.NOT_APPLICABLE,
        "Amlogic BootROM is eMMC-first — no ordinary SD install path.",
    ),
    _c(
        "amlogic-s19xp",
        U,
        MethodClass.NOT_YET_MAPPED,
        "Amlogic uses USB-OTG recovery, not a U-Boot UART console.",
    ),
    _c(
        "amlogic-s19jxp",
        N,
        MethodClass.DETECT_ONLY,
        "The exact S19j XP Amlogic package is an offline engineering artifact only. "
        "Runtime staging and persistent installation are denied.",
    ),
    _c(
        "amlogic-s19jxp",
        S,
        MethodClass.NOT_APPLICABLE,
        "Amlogic BootROM is eMMC-first — no ordinary SD install path.",
    ),
    _c(
        "amlogic-s19jxp",
        U,
        MethodClass.NOT_YET_MAPPED,
        "Amlogic uses USB-OTG recovery, not a U-Boot UART console.",
    ),
    _c(
        "amlogic-s19jproplus",
        N,
        MethodClass.HIDDEN_BEHIND_FLAG,
        "Exact S19j Pro+ Amlogic package + guarded rootfs-window installer exist. "
        "Install stays behind exact PCB/geometry/backup/restore gates.",
    ),
    _c(
        "amlogic-s19jproplus",
        S,
        MethodClass.NOT_APPLICABLE,
        "Amlogic BootROM is eMMC-first — no ordinary SD install path.",
    ),
    _c(
        "amlogic-s19jproplus",
        U,
        MethodClass.NOT_YET_MAPPED,
        "Amlogic uses USB-OTG recovery, not a U-Boot UART console.",
    ),
    # ── S21 family × Amlogic ─────────────────────────────────────────────────
    _c(
        "amlogic-s21",
        N,
        MethodClass.HIDDEN_BEHIND_FLAG,
        "Exact S21 Amlogic package + guarded rootfs-window installer exist. "
        "Install stays behind exact PCB/geometry/backup/restore gates.",
    ),
    _c(
        "amlogic-s21",
        S,
        MethodClass.NOT_APPLICABLE,
        "Amlogic BootROM is eMMC-first — no SD install path.",
    ),
    _c(
        "amlogic-s21",
        U,
        MethodClass.NOT_YET_MAPPED,
        "Amlogic uses USB-OTG recovery, not a U-Boot UART console.",
    ),
    _c(
        "amlogic-s21pro",
        N,
        MethodClass.HIDDEN_BEHIND_FLAG,
        "Exact S21 Pro Amlogic package + guarded rootfs-window installer exist. "
        "Install stays behind exact PCB/geometry/backup/restore gates.",
    ),
    _c(
        "amlogic-s21pro",
        S,
        MethodClass.NOT_APPLICABLE,
        "Amlogic BootROM is eMMC-first; no ordinary SD install path.",
    ),
    _c(
        "amlogic-s21pro",
        U,
        MethodClass.NOT_YET_MAPPED,
        "Amlogic uses USB-OTG recovery, not a U-Boot UART console.",
    ),
    _c(
        "amlogic-s21xp",
        N,
        MethodClass.DETECT_ONLY,
        "The exact S21 XP package is an offline engineering artifact only. "
        "Runtime staging and persistent installation are denied.",
    ),
    _c(
        "amlogic-s21xp",
        S,
        MethodClass.NOT_APPLICABLE,
        "Amlogic BootROM is eMMC-first; no ordinary SD install path.",
    ),
    _c(
        "amlogic-s21xp",
        U,
        MethodClass.NOT_YET_MAPPED,
        "Amlogic uses USB-OTG recovery, not a U-Boot UART console.",
    ),
    _c(
        "amlogic-t21",
        N,
        MethodClass.DETECT_ONLY,
        "T21 controller variants and a package-validation artifact are known, "
        "but no persistent-write geometry or install/rollback route is admitted.",
    ),
    _c(
        "amlogic-t21",
        S,
        MethodClass.NOT_APPLICABLE,
        "Amlogic BootROM is eMMC-first; no ordinary SD install path.",
    ),
    _c(
        "amlogic-t21",
        U,
        MethodClass.NOT_YET_MAPPED,
        "Amlogic uses USB-OTG recovery, not a U-Boot UART console.",
    ),
    # ── S19j Pro × CV1835 (Cvitek) ───────────────────────────────────────────
    _c(
        "cv1835-s19jpro",
        N,
        MethodClass.DETECT_ONLY,
        "Detection only. CV1835 has no admitted artifact, runtime, install, "
        "update, or recovery lane.",
    ),
    _c(
        "cv1835-s19jpro",
        S,
        MethodClass.NOT_APPLICABLE,
        "CV1835 BootROM is eMMC-first — SD install is structurally impossible.",
    ),
    _c(
        "cv1835-s19jpro",
        U,
        MethodClass.NOT_YET_MAPPED,
        "No bench CV1835 unit yet; UART path not mapped.",
    ),
    # ── S11 / S15 × AM1-class scaffold ───────────────────────────────────────
    _c(
        "am1-s11",
        N,
        MethodClass.DETECT_ONLY,
        "Scaffold only — detection with an evidence-gap signpost, no flash.",
    ),
    _c(
        "am1-s11",
        S,
        MethodClass.DRY_RUN_ONLY,
        "A complete typed bundle can produce an Experimental regular-file image. "
        "Raw-card writing and operator boot remain unauthorized.",
    ),
    _c(
        "am1-s11", U, MethodClass.NOT_YET_MAPPED, "Board datums not captured; UART path not mapped."
    ),
    _c(
        "am1-s15",
        N,
        MethodClass.DETECT_ONLY,
        "Scaffold / not implemented — detection only, no flash.",
    ),
    _c(
        "am1-s15",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "The exact qualified BM1391 image uses the guarded removable-card writer. "
        "Cold boot remains unwitnessed; NAND is untouched.",
    ),
    _c(
        "am1-s15", U, MethodClass.NOT_YET_MAPPED, "Board datums not captured; UART path not mapped."
    ),
    _c(
        "am1-t15",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "The exact qualified BM1391 image uses the guarded removable-card writer. "
        "Cold boot remains unwitnessed; NAND is untouched.",
    ),
    # ── Older AM1 sibling regular-file artifacts ────────────────────────────
    _c(
        "am1-s9i",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "The Toolbox builds an exact model-bound image and may write it with the guarded "
        "raw-card writer. Cold boot is unwitnessed, so this remains Experimental; NAND is untouched.",
    ),
    _c(
        "am1-s9j",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "The Toolbox builds an exact model-bound image and may write it with the guarded "
        "raw-card writer. Cold boot is unwitnessed, so this remains Experimental; NAND is untouched.",
    ),
    _c(
        "am1-s9se",
        N,
        MethodClass.DETECT_ONLY,
        "Ctrl_C43 / BM1393 native execution uses its own SD image. "
        "Persistent network installation remains unavailable.",
    ),
    _c(
        "am1-s9se",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "Select the exact C43 S9 SE native image and manifest. The generated "
        "media policy and local image validation must pass before card writing; NAND is untouched.",
    ),
    _c(
        "am1-s9se", U, MethodClass.NOT_YET_MAPPED, "UART rescue is not mapped for Ctrl_C43 / S9 SE."
    ),
    _c(
        "am1-s9k",
        N,
        MethodClass.DETECT_ONLY,
        "The BM1393/60-chip native executor uses an exact S9k SD image. "
        "Persistent network installation remains unavailable.",
    ),
    _c(
        "am1-s9k",
        S,
        MethodClass.DEVELOPER_PREVIEW,
        "Select the exact C43 S9k native image and manifest. The generated "
        "media policy and local image validation must pass before card writing; NAND is untouched.",
    ),
    _c("am1-s9k", U, MethodClass.NOT_YET_MAPPED, "UART rescue is not mapped for S9k."),
    _c(
        "am1-s9d",
        S,
        MethodClass.DRY_RUN_ONLY,
        "The Toolbox can build a model-bound regular-file image, but the dual-bus "
        "runtime topology, raw-card writing, and operator boot remain unproven.",
    ),
    _c(
        "am1-t9plus",
        S,
        MethodClass.DRY_RUN_ONLY,
        "The Toolbox can build a model-bound regular-file image, but the exact "
        "chain topology, raw-card writing, and operator boot remain unproven.",
    ),
    # ── S23 — future, not mining-capable ─────────────────────────────────────
    _c(
        "future-s23",
        N,
        MethodClass.HIDDEN_BEHIND_FLAG,
        "S23 is not mining-capable yet and has no artifact. Do not flash.",
    ),
    _c("future-s23", S, MethodClass.BLOCKED_MISSING_ARTIFACT, "No S23 image exists. Do not flash."),
    _c("future-s23", U, MethodClass.NOT_YET_MAPPED, "S23 UART path not mapped. Do not flash."),
)

_BY_KEY: dict[tuple[str, InstallMethod], MethodClassification] = {
    (row.board_target, row.method): row for row in _ROWS
}

# Readiness/TUI vocabulary -> canonical BoardDesc policy target. These aliases
# are deliberately exact; no prefix fallback may grant a sibling's authority.
_POLICY_TARGET_ALIASES: dict[str, str] = {
    "am2-s19jpro-zynq": "am2-s19j",
    "amlogic-s19j": "am3-s19jpro-aml",
    "amlogic-s19jproplus": "am3-s19jproplus",
    "amlogic-s19jxp": "am3-s19jxp",
    "amlogic-s19xp": "am3-s19xp",
    "amlogic-s19k": "am3-s19k",
    "amlogic-s21": "am3-s21",
    "amlogic-s21pro": "am3-s21pro",
    "amlogic-s21xp": "am3-s21xp",
    "amlogic-t21": "am3-t21",
    "am3-aml-s19jpro": "am3-s19jpro-aml",
    "am3-aml-s19jproplus": "am3-s19jproplus",
    "am3-aml-s19jxp": "am3-s19jxp",
    "am3-aml-s19xp": "am3-s19xp",
    "am3-aml-s19kpro": "am3-s19k",
    "am3-aml-s21": "am3-s21",
    "am3-aml-s21pro": "am3-s21pro",
    "am3-aml-s21xp": "am3-s21xp",
    "am3-aml-t21": "am3-t21",
}


@lru_cache(maxsize=1)
def _policy_rows() -> tuple[HardwareEnablementRow, ...]:
    return load_enablement_matrix()


def canonical_install_policy_target(board_target: str) -> str:
    """Resolve an exact observed board alias to the BoardDesc target."""
    return _POLICY_TARGET_ALIASES.get(board_target, board_target)


def _policy_for_target(board_target: str) -> HardwareEnablementRow | None:
    canonical = canonical_install_policy_target(board_target)
    return next((row for row in _policy_rows() if row.board_target == canonical), None)


def _classification_from_policy(
    target: str,
    method: InstallMethod,
    policy: HardwareEnablementRow,
) -> MethodClassification:
    if method is InstallMethod.NETWORK_OTA:
        if policy.persistent_update_allowed:
            if policy.public_beta_install:
                return _c(
                    target,
                    method,
                    MethodClass.PUBLIC_BETA_SUPPORTED,
                    "BoardDesc authorizes the public-beta persistent update lane.",
                    recommended=True,
                )
            if policy.install_authorization == "public_beta":
                return _c(
                    target,
                    method,
                    MethodClass.PUBLIC_BETA_EXPERIMENTAL,
                    "BoardDesc authorizes persistent update, but public first-install "
                    "promotion and live capstone evidence remain incomplete.",
                )
            return _c(
                target,
                method,
                MethodClass.HIDDEN_BEHIND_FLAG,
                "BoardDesc authorizes this persistent update only in the lab behind "
                "exact package, backup, identity, readback, and restore gates.",
            )
        return _c(
            target,
            method,
            MethodClass.DETECT_ONLY,
            "BoardDesc does not authorize a persistent network update for this target.",
        )

    if method is InstallMethod.SD_CARD:
        if policy.external_media_mode == "none":
            if policy.family in {"amlogic", "cvitek", "stm32mp15"}:
                return _c(
                    target,
                    method,
                    MethodClass.NOT_APPLICABLE,
                    "This controller has no ordinary SD install lane; use its exact "
                    "recovery transport or evidence workflow instead.",
                )
            return _c(
                target,
                method,
                MethodClass.DETECT_ONLY,
                "BoardDesc has no implemented external-media lane for this target.",
            )
        if policy.external_media_write_allowed:
            if (
                policy.external_media_authorization == "public_beta"
                and policy.external_media_maturity in {"boot_witnessed", "production"}
            ):
                return _c(
                    target,
                    method,
                    MethodClass.PUBLIC_BETA_SUPPORTED,
                    "BoardDesc authorizes the witnessed public-beta external-media lane.",
                    recommended=True,
                )
            return _c(
                target,
                method,
                MethodClass.DEVELOPER_PREVIEW,
                "BoardDesc authorizes guarded lab removable-media writing; cold boot, "
                "operator procedure, and persistent install remain separately gated.",
            )
        if policy.external_media_maturity in {"artifact_generated", "media_written"}:
            return _c(
                target,
                method,
                MethodClass.DRY_RUN_ONLY,
                "An external-media artifact exists, but BoardDesc denies raw-media "
                "write authority for this target.",
            )
        return _c(
            target,
            method,
            MethodClass.DETECT_ONLY,
            "BoardDesc does not implement an external-media product for this target.",
        )

    if method is InstallMethod.USB_OTG:
        if policy.family == "amlogic":
            if policy.board_target == "am3-s19k":
                return _c(
                    target,
                    method,
                    MethodClass.DETECT_ONLY,
                    "No exact S19k A113D USB-OTG recovery executor is admitted. "
                    "The held S19k-named recovery media targets Zynq, and the "
                    "held AML factory media does not prove a safe downgrade/write "
                    "contract.",
                )
            return _c(
                target,
                method,
                MethodClass.DEVELOPER_PREVIEW,
                "Operator-gated USB-OTG can restore an exact genuine signed "
                "pre-lock image. It is a physical recovery/unlock rail, not a "
                "generic DCENT_OS payload-substitution path.",
            )
        return _c(
            target,
            method,
            MethodClass.NOT_APPLICABLE,
            "USB-OTG recovery is not the registered recovery transport for this controller.",
        )

    return _c(
        target,
        method,
        MethodClass.NOT_YET_MAPPED,
        "UART/recovery authority is not encoded by install policy and must be "
        "proven for this exact controller separately.",
    )


def iter_classifications() -> tuple[MethodClassification, ...]:
    """Every explicit row plus all missing canonical BoardDesc policy cells."""

    rows = list(_ROWS)
    existing = {(row.board_target, row.method) for row in rows}
    try:
        policies = _policy_rows()
    except EnablementMatrixError:
        return tuple(rows)
    for policy in policies:
        for method in InstallMethod:
            key = (policy.board_target, method)
            if key not in existing:
                rows.append(_classification_from_policy(policy.board_target, method, policy))
                existing.add(key)
    return tuple(rows)


def classify(board_target: str, method: InstallMethod) -> MethodClassification:
    """Return the classification for ``(board_target, method)``.

    FAIL-CLOSED: an unlisted pairing returns a conservative default that is
    never "Supported" — Detect-Only for a known installable target's network
    method, otherwise Not-Yet-Mapped. This guarantees no board can be silently
    treated as install-ready just because it is missing from the table.
    """
    target = (board_target or "").strip()
    hit = _BY_KEY.get((target, method))
    if target in NATIVE_AM1_SD_TARGETS and method is InstallMethod.SD_CARD:
        if native_am1_sd_available(target):
            return hit
        return _c(target, method, MethodClass.DETECT_ONLY,
                  "The exact native SD workflow is implemented; this target's "
                  "image validation and generated media admission are still pending.")
    if hit is not None:
        return hit

    try:
        policy = _policy_for_target(target)
    except EnablementMatrixError:
        policy = None
    if policy is not None:
        return _classification_from_policy(target, method, policy)

    descriptor = lookup_board(target)
    if descriptor is None:
        return _c(
            target or "unknown",
            method,
            MethodClass.NOT_YET_MAPPED,
            "This board is not in the install matrix yet.",
        )
    if descriptor.installable and method is InstallMethod.NETWORK_OTA:
        return _c(
            target,
            method,
            MethodClass.DETECT_ONLY,
            "The Toolbox can detect this board but has no verified install route for it yet.",
        )
    return _c(
        target,
        method,
        MethodClass.NOT_YET_MAPPED,
        "This install method is not mapped for this board yet.",
    )


def classifications_for(board_target: str) -> dict[InstallMethod, MethodClassification]:
    """All method classifications for ``board_target``."""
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
    if sd.klass in (MethodClass.PUBLIC_BETA_SUPPORTED, MethodClass.PUBLIC_BETA_EXPERIMENTAL) or native_am1_sd_available(board_target):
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
    "am1-s9i": "Antminer S9i",
    "am1-s9j": "Antminer S9j",
    "am1-s9k": "Antminer S9k",
    "am1-s9se": "Antminer S9 SE",
    "am1-s11": "Antminer S11",
    "am1-s15": "Antminer S15",
    "am1-t15": "Antminer T15",
    "am2-s17": "Antminer S17",
    "am2-s19": "Antminer S19",
    "am2-s19pro": "Antminer S19 Pro",
    "am2-s19jpro-zynq": "Antminer S19j Pro",
    "am3-bb-s19jpro": "Antminer S19j Pro",
    "amlogic-s19j": "Antminer S19j Pro",
    "amlogic-s19k": "Antminer S19k Pro",
    "amlogic-s19xp": "Antminer S19 XP",
    "amlogic-s19jxp": "Antminer S19j XP",
    "amlogic-s19jproplus": "Antminer S19j Pro+",
    "amlogic-s21": "Antminer S21",
    "amlogic-s21pro": "Antminer S21 Pro",
    "amlogic-s21xp": "Antminer S21 XP",
    "amlogic-t21": "Antminer T21",
    "cv1835-s19jpro": "Antminer S19j Pro",
    "cv1835-s19kpro": "Antminer S19k Pro",
    "am3-s19k": "Antminer S19k Pro",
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
    if classify(target, InstallMethod.UART_RESCUE).klass is not MethodClass.DEVELOPER_PREVIEW:
        return None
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
