# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline access+install playbook for every Antminer control-board family.

North Star Prepare/Install step: one honest answer per control-board family
(XIL/Zynq, BB/BeagleBone, AML/Amlogic, CV/CVitek) to the question
"how do I get root access and DCENT_OS onto THIS board?".

Composition rules (do not regress):

* **Read-only and offline.** This module never contacts a miner, never
  opens SSH, never writes a block device, and never authorizes execution.
  Every emitted ``plan_command`` is the plan/dry-run form of a real
  command; execution gates (``--yes``, ``--live-burn``, ...) are described
  in prose, never baked into a copy-paste command.
* **No second truth.** Install routes come from
  :mod:`dcent_toolbox.core.route_registry` (the planner registry view),
  DCENT_OS readiness comes from the bundled hardware-enablement matrix,
  and flash readiness comes from :func:`build_flash_readiness`. The only
  static data here is the access ladder, the control-board swap table,
  and per-family narrative that has no other home.
* **Fail-closed family honesty.** CVitek stays structurally denied (no
  software SSH-enable or install path exists for anyone); Amlogic
  Sept-2025+ stock stays hardware-only; Zynq post-July-2019 web stays
  SD-rail. A board never becomes "installable" here without a matrix row
  whose ``install_authorization`` admits it.
* **Model names never unique-pick a board.** The swap table maps a miner
  model to ALL control boards that model shipped on; callers must treat
  multi-board models as ambiguous until the family is observed.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
from shlex import quote
from typing import Any, Iterable, Sequence

from dcent_toolbox.core.am2_xilinx_held_media_census import (
    HELD_XILINX_MEDIA,
    S19_PRO_HYDRO_120_ARCHIVE_TARGET,
    S19_PRO_HYDRO_120_TARGET,
)
from dcent_toolbox.core.am3_bb_reference_model import PROFILES as BB_REFERENCE_MODELS
from dcent_toolbox.core.am3_bb_reference_model import S19K_PRO as BB_S19K_PRO
from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import S19J_PRO_PIC as AML_S19J_PRO_PIC
from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import SUPPORTED_TARGETS as AML_S19_STOCK_INPUT_TARGETS
from dcent_toolbox.core.cv1835_bcb100_variant_evidence import S19_SERIES_RUNTIME_PROFILES
from dcent_toolbox.core.cv1835_model_lineage import LINEAGE as CVITEK_MODEL_LINEAGE, U3_TARGET as CVITEK_U3_TARGET
from dcent_toolbox.core.cv1835_stock_boot_inputs import (
    S19J_PRO as CV1835_S19J_PRO,
    S21_PLUS_HYDRO as CV1835_S21_PLUS_HYDRO,
    SUPPORTED_TARGETS as CV1835_STOCK_BOOT_INPUT_TARGETS,
)
from dcent_toolbox.core.dcentos_install_matrix import (
    HardwareEnablementRow,
    load_enablement_matrix,
)
from dcent_toolbox.core.flash_readiness import (
    BB_S19J_PRO_A,
    BB_S19J_PRO_PLUS_TARGET,
    BB_STOCK_BOOT_INPUT_TARGETS,
    CVITEK_U3_MODEL_SCOPE,
    DATED_AMLOGIC_STOCK_RECOVERY_TARGETS,
    S19_88_MANAGEMENT_TARGET,
    S19_126_MANAGEMENT_TARGET,
    S19J_PLUS_MANAGEMENT_TARGET,
    S19_AMLOGIC_MANAGEMENT_MODELS,
    S19_XP_PLUS_MANAGEMENT_TARGET,
    S21_MANAGEMENT_MODEL_VERIFIERS,
    S23E_MODEL_COMMANDS,
    S23E_MODEL_PROOF_CEILING,
    AMLOGIC_FIT_MODELS,
    FlashReadinessRow,
    SDCARD_STATE_NATIVE_MODEL_QUALIFIED,
    bb_model_commands,
    build_flash_readiness,
    cvitek_model_commands,
    dated_amlogic_stock_recovery_previews,
    stock_boot_input_preview,
)
from dcent_toolbox.core.route_registry import RouteInfo, list_routes
from dcent_toolbox.core.am3_bb_merged_stock_boot_inputs import S19J_PRO_PIC as BB_S19J_PRO_PIC
from dcent_toolbox.core.s19xpplus_fit_media import CVITEK as XP_PLUS_CVITEK, XILINX as XP_PLUS_XILINX
from dcent_toolbox.core.s19xpplus_fit_media import PROFILES as XP_PLUS_FIT_MODELS
from dcent_toolbox.core.s19k_honesty import S19K_TRACK1_POOL_EVIDENCE
from dcent_toolbox.core.s19j_xp_zynq_reference import TARGET as S19J_XP_ZYNQ_REFERENCE_TARGET
from dcent_toolbox.core import s19kpro_dashed_reference as s19k_reference
from dcent_toolbox.core.s23e_sd_inputs import TARGET as S23E_U2H_TARGET
from dcent_toolbox.core.s23_stock_recovery import S23_STOCK_RECOVERY_TARGETS
from dcent_toolbox.core.t21_hashboard_reference import ZYNQ_TARGET as T21_ZYNQ_REFERENCE_TARGET
from dcent_toolbox.core.zynq_stock_boot_inputs import S19J_PRO_PIC as ZYNQ_S19J_PRO_PIC
from dcent_toolbox.core.zynq_stock_boot_inputs import S21E_HYDRO


ADVISOR_SCHEMA_VERSION = 1

# Advisor family keys (operator vocabulary) → canonical join keys.
FAMILY_XIL = "xil"
FAMILY_BB = "bb"
FAMILY_AML = "aml"
FAMILY_CV = "cv"
ADVISOR_FAMILIES: tuple[str, ...] = (FAMILY_XIL, FAMILY_BB, FAMILY_AML, FAMILY_CV)
_S21E_HYDRO_AMLOGIC = "amlogic-s21ehydro"

# board_family vocabulary used by install facts (installer.py) and flash
# readiness rows, joined to each advisor family.
_FACT_FAMILIES: dict[str, frozenset[str]] = {
    FAMILY_XIL: frozenset({"am1", "am2", "zynq"}),
    FAMILY_BB: frozenset({"am3-bb", "beaglebone"}),
    FAMILY_AML: frozenset({"amlogic", "am3"}),
    FAMILY_CV: frozenset({"cv1835", "cvitek"}),
}

# family field of the hardware-enablement matrix rows.
_MATRIX_FAMILIES: dict[str, str] = {
    FAMILY_XIL: "zynq",
    FAMILY_BB: "beaglebone",
    FAMILY_AML: "amlogic",
    FAMILY_CV: "cvitek",
}

# Access-ladder step kinds, ordered by how much operator physical work
# they need. Software steps are pure network; assisted-physical need a
# card/cable the operator holds; physical need bench/UART access.
KIND_SOFTWARE = "software"
KIND_ASSISTED_PHYSICAL = "assisted-physical"
KIND_PHYSICAL = "physical"
KIND_NOT_AVAILABLE = "not-available"

# Honest step states (proof vocabulary; do not inflate).
STATE_IMPLEMENTED = "implemented"
STATE_PROVEN = "proven-live"
STATE_OPERATOR_GATED = "implemented-operator-gated"
STATE_PLAN_ONLY = "plan-only"
STATE_BENCHED = "bench-gated"
STATE_BLOCKED_ANYONE = "blocked-for-anyone"
# A lane a third party publishes as working (primary-source verified) but
# DCENT has not confirmed or replicated. Never presented as a DCENT
# capability; always paired with the evidence citation.
STATE_THIRD_PARTY_PUBLISHED = "published-third-party-dcent-unconfirmed"


@dataclass(frozen=True)
class AccessStep:
    """One rung of the SSH/root access ladder for a board family."""

    step: int
    kind: str
    name: str
    plan_command: str
    state: str
    applies_to: str
    gates: str = ""
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "kind": self.kind,
            "name": self.name,
            "plan_command": self.plan_command,
            "execution_gates": self.gates,
            "state": self.state,
            "applies_to": self.applies_to,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class BlockedLane:
    """A lane that cannot execute today, and the honest workaround."""

    lane: str
    reason: str
    workaround: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "lane": self.lane,
            "reason": self.reason,
            "workaround": self.workaround,
        }


# ---------------------------------------------------------------------------
# Static access ladders
# ---------------------------------------------------------------------------


def _xil_ladder() -> tuple[AccessStep, ...]:
    return (
        AccessStep(
            step=1,
            kind=KIND_SOFTWARE,
            name="Credential walk (read-only)",
            plan_command="dcent password <ip>",
            state=STATE_IMPLEMENTED,
            applies_to="all stock/vendor sources",
            notes=(
                "Recovers the web/SSH credential (stock HTTP digest default "
                "root:root; SSH comes up root:admin after the enabler)."
            ),
        ),
        AccessStep(
            step=2,
            kind=KIND_SOFTWARE,
            name="Web signature-bypass cascade + SSH enabler",
            plan_command="dcent unlock <ip> --plan",
            state=STATE_PROVEN,
            applies_to=(
                "stock Zynq pre-Jul-2019 (CGI overwrite) and the exact "
                "Jul-31-2019 build (runme.sh patcher); other Jul-2019 "
                "builds are UNKNOWN_NEEDS_HARDWARE"
            ),
            gates=(
                "Execution needs an explicit --method plus --yes; "
                "`--method auto` stays plan-only by design."
            ),
            notes=(
                "POST_JUL_2019 stock is NOT web-bypassable; the cascade "
                "shifts to the SD rail (next step). Investigation: "
                "internal development notes"
            ),
        ),
        AccessStep(
            step=3,
            kind=KIND_ASSISTED_PHYSICAL,
            name="SD-card boot rail (any firmware date)",
            plan_command="dcent sdcard matrix",
            state=STATE_IMPLEMENTED,
            applies_to="am1-s9 public-beta boot; am2 lab recovery images",
            gates=(
                "dcent sdcard write --dry-run first; writing the card is "
                "operator-authorized and refuses OS disks."
            ),
            notes=(
                "S9-class Zynq RSA eFuse is NOT burned, so SD boot bypasses "
                "every signature check — this is the workaround rail when "
                "the web cascade is refused (post-Jul-2019 stock) or the "
                "unit is bricked. JP4 jumper selects SD boot."
            ),
        ),
        AccessStep(
            step=4,
            kind=KIND_PHYSICAL,
            name="U-Boot UART console rescue",
            plan_command="dcent uart uboot-console --plan",
            state=STATE_OPERATOR_GATED,
            applies_to="any Zynq unit with the UART header exposed",
            gates=(
                "Live driver needs confirm/--yes; saveenv is separately "
                "destructive-gated."
            ),
            notes="Root shell, env flip via fw_setenv only, or TFTP boot without flash.",
        ),
        AccessStep(
            step=5,
            kind=KIND_SOFTWARE,
            name="Already on a vendor OS (BraiinsOS/VNish/LuxOS)",
            plan_command="dcent install <ip> --plan",
            state=STATE_IMPLEMENTED,
            applies_to="am1-s9 from BraiinsOS/VNish (UBI replace); am2 XIL only as DCENT_OS self-update today",
            notes=(
                "Vendor SSH already works on these sources; the am2 "
                "vendor-source first install is typed but not published: "
                "the capsule contract + staged plan exist "
                "(`dcent am2-first-install plan`), the signed capsule is "
                "still a firmware-side deliverable."
            ),
        ),
    )


def _bb_ladder() -> tuple[AccessStep, ...]:
    return (
        AccessStep(
            step=1,
            kind=KIND_SOFTWARE,
            name="Stock SSH is already on (miner:miner, uid 1000)",
            plan_command="dcent password <ip>",
            state=STATE_IMPLEMENTED,
            applies_to="stock Bitmain BB (S19j / S19j Pro BB18 boards)",
            notes=(
                "Root SSH is blocked by stock (/bin/false + dropbear -w); "
                "HTTP digest is root:root. If port 22 is closed the toolbox "
                "reports needs_manual_unlock — re-enable via the web UI or "
                "the UART header first."
            ),
        ),
        AccessStep(
            step=2,
            kind=KIND_SOFTWARE,
            name="tcp/22322 root privilege escalation",
            plan_command="dcent install <ip> --auto-unlock --dry-run",
            state=STATE_OPERATOR_GATED,
            applies_to="stock BB with SSH up (miner:miner) and the 22322 listener reachable",
            gates=(
                "Escalation runs only under --yes with confirm; install "
                "NEVER proceeds against a unit that stayed non-root."
            ),
            notes=(
                "Unauthenticated stock listener (IOC DCENT-2026-012) mints "
                "a durable root foothold verified by nonce + id readback "
                "over the existing SSH session. DirtyCow stays a vetted "
                "plan-only fallback and is never auto-fired."
            ),
        ),
        AccessStep(
            step=3,
            kind=KIND_PHYSICAL,
            name="UART J1 U-Boot/console access",
            plan_command="dcent uart uboot-console --plan",
            state=STATE_OPERATOR_GATED,
            applies_to="any BB18 board (J1 header, 115200, 3.3 V)",
            gates="Live pyserial driver needs confirm_live/--yes.",
            notes=(
                "Also the manual path when port 22 is closed: root shell "
                "or boot-without-flash without touching NAND."
            ),
        ),
        AccessStep(
            step=4,
            kind=KIND_SOFTWARE,
            name="LuxOS source: vendor uninstall back to stock",
            plan_command="dcent install <ip> --auto-unlock --plan",
            state=STATE_PLAN_ONLY,
            applies_to="LuxOS BB units (the lab unit lane)",
            notes=(
                "Route luxos-am3-bb-uninstall-then-stock-sd_first_boot: "
                "revert to stock first, confirm stock behaviour, then boot "
                "the DCENT_OS SD payload."
            ),
        ),
        AccessStep(
            step=5,
            kind=KIND_SOFTWARE,
            name="NAND OTA lane (typed gap — the BB install endgame)",
            plan_command=(
                "dcent bb-nand-first-install plan --board-target "
                "am3-bb-s19jpro --source <stock-bbctrl-12part|luxos-bb-nvdata-rootfs>"
            ),
            state=STATE_PLAN_ONLY,
            applies_to=(
                "any rooted BB S19j Pro (stock after step 2, or LuxOS "
                "directly — both dialects are typed)"
            ),
            notes=(
                "Network access is already solved on BB, so once DCENT_OS "
                "proves itself on metal the OTA lane needs no new access "
                "work. The lane shape is industry-proven (a production "
                "competitor network-installer writes the nvdata MTD window "
                "on this exact board class and keeps the mtd8 factory "
                "recovery as rollback). Gated on: SD cold-boot witness first, then "
                "the signed transition capsule, live layout capture, "
                "full-NAND backup + restore proof, and the "
                "persistent_update_allowed policy flip."
            ),
        ),
    )


def _aml_ladder() -> tuple[AccessStep, ...]:
    return (
        AccessStep(
            step=1,
            kind=KIND_SOFTWARE,
            name="Lock-window classification (read-only)",
            plan_command="dcent amlogic-unlock <ip> --plan",
            state=STATE_IMPLEMENTED,
            applies_to="all Amlogic stock/custom sources",
            notes=(
                "Verdicts: not_locked (pre-Mar-2024), unlockable_otg "
                "(Mar-2024..Aug-2025), blocked_usb_fused (Sept-2025+, "
                "card-recovery handler disabled). Locked stock usually "
                "ships with NO SSH, so operator overrides (--fw-date, "
                "--model, --board-type) are first-class."
            ),
        ),
        AccessStep(
            step=2,
            kind=KIND_SOFTWARE,
            name="Pre-Mar-2024 stock: not locked",
            plan_command="dcent install <ip> --plan",
            state=STATE_IMPLEMENTED,
            applies_to="stock firmware dated before 2024-03-01",
            notes=(
                "Unsigned firmware is still accepted; no unlock needed. "
                "Proceed on the rootfs-window install routes once root SSH "
                "exists (web flash of a bridge firmware is the classic path)."
            ),
        ),
        AccessStep(
            step=3,
            kind=KIND_ASSISTED_PHYSICAL,
            name="USB-OTG downgrade unlock (Mar-2024..Aug-2025)",
            plan_command="dcent amlogic-unlock <ip> --plan",
            state=STATE_OPERATOR_GATED,
            applies_to="locked stock in the OTG window (two valid downgrade windows: pre-Mar-2024 and Jul-2024..Feb-2025 images)",
            gates=(
                "--live-burn plus --yes; model-matched pre-lock recovery "
                "image is a HARD anti-brick gate; slot-less CBE variants "
                "route to host-driven burn-tool world mode."
            ),
            notes=(
                "Flashes a genuine older SIGNED Bitmain image over the "
                "micro-USB OTG port to drop below the lock cutover, then "
                "chains into the rootfs-window lab routes. The operator "
                "performs the physical card/cable steps; the toolbox plans, "
                "drives the burn tool, and fail-closed verifies."
            ),
        ),
        AccessStep(
            step=4,
            kind=KIND_SOFTWARE,
            name="Bridge firmware with root SSH (BraiinsOS+/LuxOS)",
            plan_command="dcent install <ip> --plan",
            state=STATE_IMPLEMENTED,
            applies_to="units already running BraiinsOS+/LuxOS with root SSH",
            notes=(
                "Host-driven rootfs-window writer (write + readback + NO "
                "auto-reboot) behind the rootfs_window_lab routes; requires "
                "a restore-verified backup of THIS unit first "
                "(dcent backup prepare-lab). 2026-08-15: the same guarded "
                "route is also drivable as fleet OTA — `dcent ota "
                "update-fleet <ip> -f dcentos-sysupgrade-am3-<model>.tar "
                "--artifact-dir <restore_verified_dir>`."
            ),
        ),
        AccessStep(
            step=5,
            kind=KIND_SOFTWARE,
            name="Post-Sept-2025 stock (2025-late/2026 generation): direct network install",
            plan_command="dcent fingerprint <ip>",
            state=STATE_THIRD_PARTY_PUBLISHED,
            applies_to=(
                "stock firmware NEWER than September 2025 (third-party the reference installer "
                "covers up to March 2026; S19k Pro FR-1.28 excluded, S21 "
                "Pro+/Pro FR-1.96 by request)"
            ),
            gates=(
                "Mechanism CONFIRMED by RE 2026-08-14 of the held "
                "third-party installer corpus: per-stock-label web unlocks "
                "(FR-1.12/1.76/1.104 + FR-1.28 race) -> confused-deputy "
                "sudoers root -> bundled dropbear+SFTP -> board-specific "
                "NAND write. Building DCENT's own per-label strategy "
                "modules is the engineering lane; never copy foreign "
                "payloads (analysis only)."
            ),
            notes=(
                "CORRECTION 2026-08-14 of the earlier industry-wide-block "
                "claim: the reference vendor's published compatibility table "
                "states verbatim 'Compatible: February 2024 or prior, and "
                "newer than September 2025' and the reference installer's "
                "Apr-May 2026 releases added install support over the latest "
                "stock firmwares. Only the microSD/OTG RECOVERY rail is "
                "still blocked on Sept-2025+ stock (the vendor's 2026-03 "
                "recovery guide, unchanged). Evidence: held RE corpus + the "
                "vendor's published FAQ/release notes (recorded in the "
                "board-install-advisor deliverable doc)."
            ),
        ),
        AccessStep(
            step=6,
            kind=KIND_SOFTWARE,
            name="Locked middle window (Mar-2024..Sept-2025): official-upgrade escape",
            plan_command="dcent stock-unlock probe <ip>",
            state=STATE_THIRD_PARTY_PUBLISHED,
            applies_to=(
                "units that can still take Bitmain-official signed stock "
                "upgrades through the vendor web UI"
            ),
            gates=(
                "vendor-documented for the incompatible set ('upgrade to a "
                "later stock firmware version first'); the DCENT USB-OTG "
                "downgrade rail (step 3) stays the alternative that does "
                "not depend on Bitmain's upgrade chain."
            ),
            notes=(
                "The lock only ever blocked THIRD-PARTY firmware; official "
                "signed Bitmain upgrades always install. Upgrading a "
                "locked-era unit to a post-Sept-2025 (2026) stock build "
                "lands it in the directly-installable generation — a "
                "software-only path with no OTG and no SD card. [DCENT "
                "synthesis of the vendor-documented flow; per-model exceptions "
                "FR-1.28/FR-1.39 apply.]"
            ),
        ),
        AccessStep(
            step=7,
            kind=KIND_PHYSICAL,
            name="Recovery on Sept-2025+ stock (microSD/OTG rail)",
            plan_command="dcent controlboard-route --list-targets",
            state=STATE_BLOCKED_ANYONE,
            applies_to="units already on Sept-2025-era stock that cannot take a network install",
            notes=(
                "The recovery rail specifically stays hardware-only: "
                "Sept-2025+ stock disables the microSD/card-recovery handler "
                "(the vendor's still-current 2026-03 recovery guide). Fallbacks: "
                "control-board swap (see swap options) or bench external-"
                "eMMC reflash with a genuine older signed image "
                "(anti-rollback risk)."
            ),
        ),
    )


def _cv_ladder() -> tuple[AccessStep, ...]:
    return (
        AccessStep(
            step=1,
            kind=KIND_SOFTWARE,
            name="Userspace update rail (daemons listener + upgrade.cgi→daemonc)",
            plan_command="dcent stock-unlock plan --board-family cv",
            state=STATE_THIRD_PARTY_PUBLISHED,
            applies_to=(
                "CV1835 stock S19j Pro (desk-proven on the held 20221226 "
                "merge rootfs; challenge session 2026-08-14)"
            ),
            gates=(
                "DCENT payloads NOT built (re_pending engineering target): "
                "needs the CV daemons protocol/port (binary absent from "
                "the partial held extraction) or the CV daemonc BMU "
                "parser generation, plus our own root chain. Never copy "
                "foreign payloads (analysis-only corpus)."
            ),
            notes=(
                "CHALLENGE CORRECTION 2026-08-14 (desk-proven on held "
                "stock): S67update-daemon starts /usr/sbin/daemons — the "
                "same update-daemon.c system()-listener family as the BB "
                "tcp/22322 root lane this toolbox already unlocks; and "
                "the web upgrade.cgi hands update.bmu to /usr/sbin/daemonc "
                "with the verification key at etc/bitmain.pub, a "
                "FILESYSTEM file. VNish 1.2.7 (build 2025-12-22) ships a "
                "CV S19j Pro installer whose bootos.sh runs ON the stock "
                "rootfs as a userspace overlay (stock kernel/boot chain "
                "untouched — the FIP lock is irrelevant to this rail); "
                "The current ePIC public FAQ lists Amlogic, Xilinx and "
                "BeagleBone stock controllers; it does not corroborate "
                "this CV rail. The FIP "
                "block applies ONLY to the SD/boot rail (step 2's "
                "gates), never to this userspace OTA rail."
            ),
        ),
        AccessStep(
            step=2,
            kind=KIND_ASSISTED_PHYSICAL,
            name="Bitmain-signed sd2nand SD recovery (stock restore/downgrade)",
            plan_command="dcent sdcard matrix",
            state=STATE_THIRD_PARTY_PUBLISHED,
            applies_to=(
                "CVITEK boards with a Bitmain sd2nand-cvctrl recovery image "
                "published for the model (S19k Pro documented; VNish's "
                "unlock matrix lists Cvitek; video evidence covers T21, "
                "S19k Pro, S19j XP, S19 XP)"
            ),
            gates=(
                "Bitmain-signed images only (passes BMU validation; the "
                "FIP lock is exactly why a DCENT-built SD image cannot "
                "exist). Downgrades/restores STOCK — it does not install "
                "DCENT_OS. Whether newest stock still probes SD is "
                "unverified."
            ),
            notes=(
                "Luxor's KB documents the flow verbatim: FAT32 SD with the "
                "sd2nand-cvctrl zip, power on, 'The SD card will flash the "
                "NAND device... LED will turn green... less than one "
                "minute', then Commander installs LuxOS over the network "
                "onto the pre-Mar-2024 stock. VNish ships CV NAND overlay "
                "installers that run from stock the same way. This is the "
                "vendor-proven lane SHAPE a future DCENT CV build would "
                "follow (SD downgrade -> overlay/sysupgrade install from "
                "running stock) — no DCENT build exists today."
            ),
        ),
        AccessStep(
            step=3,
            kind=KIND_SOFTWARE,
            name="Runtime candidate under vnish-anthillos (never auto-starts)",
            plan_command="dcent cv1835-runtime plan",
            state=STATE_PLAN_ONLY,
            applies_to="cv1835-s19jpro running vnish-anthillos-1.2.6",
            notes=(
                "Stages /nvdata/anthillos/dcentos-runtime-candidate and "
                "re-injects via the hash-pinned vendor helper; never "
                "writes GPT/FIP/boot and never boots the candidate "
                "unattended. Bench-gated."
            ),
        ),
        AccessStep(
            step=4,
            kind=KIND_PHYSICAL,
            name="Control-board swap to XIL/BB/AML (the working DCENT workaround)",
            plan_command="dcent board-advisor --family xil",
            state=STATE_IMPLEMENTED,
            applies_to="S19j Pro exists on all four board families; several SKUs exist on AML",
            notes=(
                "Swap the CV1835 control board for a XIL/BB/AML board of "
                "the SAME miner model and install DCENT_OS there; see the "
                "swap_options block for per-model targets and their "
                "authorization. Unchanged by the step-1 correction: this "
                "is the TODAY path while the DCENT CV userspace lane is "
                "unbuilt (no CV build target)."
            ),
        ),
    )


_LADDERS = {
    FAMILY_XIL: _xil_ladder,
    FAMILY_BB: _bb_ladder,
    FAMILY_AML: _aml_ladder,
    FAMILY_CV: _cv_ladder,
}


# ---------------------------------------------------------------------------
# Static narrative: stock SSH state + DCENT_OS build-side readiness
# ---------------------------------------------------------------------------


_STOCK_SSH_STATE = {
    FAMILY_XIL: (
        "Locked stock ships SSH disabled; the web cascade starts it as "
        "root:admin. Vendor OSes (BraiinsOS/VNish/LuxOS) ship SSH on."
    ),
    FAMILY_BB: (
        "Stock ships SSH on as miner:miner (uid 1000); root SSH blocked "
        "until the 22322 privesc or UART console."
    ),
    FAMILY_AML: (
        "Locked stock (Mar-2024+) usually ships with NO SSH; pre-Mar-2024 "
        "stock and bridge firmwares have SSH."
    ),
    FAMILY_CV: (
        "Stock ships SSH disabled — but the enable surface is not "
        "hardware-blocked (challenge correction 2026-08-14): stock runs "
        "the daemons system()-listener (S67update-daemon) and the "
        "upgrade.cgi→daemonc BMU rail, the same userspace class the "
        "vendors unlock to install on CV stock today. DCENT payloads "
        "re_pending; the FIP lock applies to the SD/boot rail only."
    ),
}

# DCENT_OS build-side readiness per family. Static because the firmware
# repo is the source of truth and the toolbox only mirrors it here as
# guidance (the binding gates stay in the enablement matrix).
_DCENTOS_SIDE = {
    FAMILY_XIL: {
        "build_targets": ["am1-s9", "am2-s19jpro", "am2-s19pro"],
        "artifact": (
            "OpenWrt-style sysupgrade tar (kernel FIT + squashfs root + "
            "MANIFEST.json, Ed25519-signed for releases)."
        ),
        "signed_beta_artifacts": [
            "DCENTOS_XIL1_S9_beta20260617.tar",
            "DCENTOS_XIL3_S19jPro_beta20260617.tar",
        ],
        "gaps": [
            "am2 vendor-source first install: the capsule CONTRACT now "
            "exists (`dcent am2-first-install contract` + offline "
            "inspector + staged plan); the signed capsule itself is still "
            "unpublished (firmware-side build against the contract).",
            "recovery_maturity=not_implemented for all zynq rows.",
        ],
    },
    FAMILY_BB: {
        "build_targets": ["am3-bb-s19jpro"],
        "artifact": (
            "SD payload tar + VNish-bootbin flashable .img (NOT a NAND "
            "package; persistent_update_allowed=false by policy)."
        ),
        "signed_beta_artifacts": [],
        "gaps": [
            "cold-boot witness of the SD image still pending; boot chain "
            "artifacts are operator-supplied under the s19j-io-v2 policy.",
            "no NAND writer until physical SD recovery + full backup + "
            "restore proof exist.",
        ],
    },
    FAMILY_AML: {
        "build_targets": [
            "am3-s21",
            "am3-s21pro",
            "am3-s19k",
            "am3-s19xp",
            "am3-s19jxp",
            "am3-s19jproplus",
            "am3-s19jpro-aml",
        ],
        "artifact": (
            "sysupgrade-shaped tar whose root is a uImage-wrapped gzip CPIO "
            "for the evidence-backed host-driven rootfs window at mtd5+0x5100000. "
            "S19 XP, S19j XP, and S21 XP are excluded: their recipes are "
            "non-installable package evidence. T21 is excluded for the same "
            "reason. The S19k artifact is inspection-only while its persistent "
            "update policy remains false."
        ),
        "signed_beta_artifacts": [],
        "gaps": [
            "host-driven install contract: target-side sysupgrade is "
            "unsupported; every write needs root SSH + restore-verified "
            "backup of the exact unit.",
            "revert scripts exist but live restore proofs are pending "
            "(recovery_maturity=not_implemented).",
            "S21 XP is package-only: its exact ttyS3/ttyS2/ttyS1 route and "
            "PIC1704 production protocol are not implemented.",
            "S19 XP and S19j XP are package-only: deployed-board identity, "
            "PIC/PSU selection, safe lifecycle, and persistent recovery are "
            "unresolved.",
            "T21 has no AML writer or stock-revert route; its storage geometry, "
            "boot selection, and rollback contract must be reconstructed first.",
        ],
    },
    FAMILY_CV: {
        "build_targets": [],
        "artifact": (
            "None. The CV1835 build lane is intentionally fail-closed "
            "(no firmware, sysupgrade, or supported analysis-artifact lane)."
        ),
        "signed_beta_artifacts": [],
        "gaps": [
            "no DCENT_OS CV1835 build target, no eMMC writer, no bootstrap "
            "transport proof; a bench unit is required to even start RE.",
            "structural: U-Boot has no MMC env save backend and the only "
            "observed selector is the p2 content selector at LBA 40960 "
            "with no safe marker-write transaction.",
        ],
    },
}

_BLOCKED_LANES = {
    FAMILY_XIL: (
        BlockedLane(
            lane="am2 XIL vendor-source first install (stock/BraiinsOS/VNish/LuxOS → DCENT_OS)",
            reason=(
                "Typed evidence gap: no authenticated, versioned "
                "first-install capsule is PUBLISHED yet; stock single-slot "
                "NAND (held S19j Pro decode 2026-08-15: 7 partitions "
                "mtd0-mtd6, volatile ramdisk root) cannot host DCENT_OS "
                "in place. The typed "
                "capsule contract + offline inspector + staged plan now "
                "exist (2026-08-14): `dcent am2-first-install "
                "contract|inspect|plan`; the decoded maps + /proc/mtd "
                "matcher + stage1 writer contract are `dcent "
                "stock-nand-writer contract|match|plan`."
            ),
            workaround=(
                "Only the DCENT_OS→DCENT_OS self-update persistent-lab "
                "route executes today; the AM2 SD recovery image is the "
                "lab fallback. S9 (am1) remains the public-beta first "
                "install anchor. The first-install lane is staged behind "
                "the capsule contract: firmware publishes the signed "
                "transition capsule, then `dcent am2-first-install plan "
                "--board-target <t> --source <layout> --capsule <path>` "
                "walks recovery media → backup → dry-run → witnessed "
                "capstone."
            ),
        ),
        BlockedLane(
            lane="post-July-2019 stock web unlock",
            reason="NOT_BYPASSABLE: RSA wall in stock web CGI.",
            workaround=(
                "Rail shift to SD boot (RSA eFuse not burned on S9-class) "
                "or the U-Boot UART console."
            ),
        ),
    ),
    FAMILY_BB: (
        BlockedLane(
            lane="NAND persistent install",
            reason=(
                "Policy: external_media_only topology; no NAND writer "
                "until physical SD recovery, full backup, and restore "
                "proof exist."
            ),
            workaround=(
                "SD-first boot (dcentos-am3-bb-s19jpro-vnish-bootbin.img); "
                "pulling the card reverts to the on-board firmware."
            ),
        ),
        BlockedLane(
            lane="root access with port 22 closed",
            reason=(
                "The 22322 privesc needs an existing SSH session to prove "
                "root; closed SSH is needs_manual_unlock."
            ),
            workaround=(
                "Re-enable SSH out-of-band (web UI) or use the UART J1 "
                "U-Boot console (dcent uart uboot-console --plan)."
            ),
        ),
    ),
    FAMILY_AML: (
        BlockedLane(
            lane="microSD/OTG recovery on Sept-2025+ stock",
            reason=(
                "CORRECTED 2026-08-14: this wall is now scoped to the "
                "RECOVERY rail only — Sept-2025+ stock disables the "
                "microSD/card-recovery handler (the vendor's still-current "
                "recovery guide). The old 'no software path for anyone, "
                "industry-wide' claim is retired: the reference vendor's FAQ lists stock "
                "'newer than September 2025' as directly installable and "
                "the reference installer's v0.11-0.13 added that support (up to March 2026 "
                "stock, per-build exceptions FR-1.28/FR-1.96). DCENT has "
                "not confirmed the mechanism (binaries-only installer)."
            ),
            workaround=(
                "Installable generation: direct network install "
                "(third-party-published; RE the mechanism for a DCENT rail). Locked-era "
                "units: official Bitmain upgrade to a later stock version "
                "first (vendor-documented escape), or the DCENT USB-OTG "
                "downgrade. Recovery-only cases: control-board swap or "
                "bench external-eMMC reflash (anti-rollback risk)."
            ),
        ),
        BlockedLane(
            lane="target-side sysupgrade",
            reason=(
                "Unsupported by contract: Amlogic installs are host-driven "
                "rootfs-window writes only."
            ),
            workaround=(
                "Use the host writer behind the rootfs_window_lab routes "
                "(root SSH + restore-verified artifact dir + operator "
                "flags)."
            ),
        ),
    ),
    FAMILY_CV: (
        BlockedLane(
            lane="every DCENT_OS install lane on CV1835",
            reason=(
                "CORRECTED 2026-08-14 (VNish/Luxor check): the old 'no "
                "software path for anyone / no SD lane ever' framing was "
                "over-broad. Precisely: the BootROM never boots an "
                "unsigned SD image (FIP RSA+AES eFuse lock), DCENT_OS has "
                "no CV1835 build target (matrix row denied), and no safe "
                "env/selector write path exists — so no DCENT lane exists "
                "today. BUT Bitmain publishes signed sd2nand-cvctrl SD "
                "recovery images (CVITEK NAND reflash; Luxor KB + VNish "
                "unlock matrix), and vendor firmware DOES install over "
                "the network onto pre-Mar-2024 CVitek stock (Luxor "
                "Commander flow; VNish CV NAND overlay installers)."
            ),
            workaround=(
                "Today: swap the control board for a same-model XIL/BB/AML "
                "board (S19j Pro exists on all four families) and install "
                "DCENT_OS there. Future DCENT CV lane (vendor-proven "
                "shape): optional Bitmain sd2nand SD downgrade -> "
                "overlay/sysupgrade install from running stock — requires "
                "a DCENT_OS CV1835 build target first. Runtime candidate "
                "staging under vnish-anthillos remains bench-gated."
            ),
        ),
    ),
}


# ---------------------------------------------------------------------------
# Control-board swap table
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BoardVariant:
    """One control board a miner model shipped on."""

    model: str
    board_target: str
    advisor_family: str
    notes: str = ""
    # True for CV1835 classifier SKUs that have no enablement-matrix row
    # (the family-level refusal covers them).
    classifier_sku_only: bool = False
    # Held, byte-exact recovery media exists, but there is no registered
    # DCENT_OS board descriptor or installable package target.
    recovery_only_unregistered: bool = False


_SWAP_TABLE: tuple[BoardVariant, ...] = (
    BoardVariant("S9", "am1-s9", FAMILY_XIL, "the public-beta first-install anchor"),
    BoardVariant("S19j Pro", "am2-s19j", FAMILY_XIL, "self-update persistent lab; install facts alias this target as am2-s19jpro-zynq"),
    BoardVariant("S19j Pro", "am3-bb-s19jpro", FAMILY_BB, "SD-first lab"),
    BoardVariant("S19j Pro", "am3-s19jpro-aml", FAMILY_AML, "rootfs-window lab"),
    BoardVariant("S19j Pro", "cv1835-s19jpro", FAMILY_CV, "denied; swap source, not target"),
    BoardVariant("S19j Pro-A", BB_S19J_PRO_A.target, FAMILY_BB, "Authenticated exact Bitmain boot inputs",
                 recovery_only_unregistered=True),
    BoardVariant("S19j Pro+", BB_S19J_PRO_PLUS_TARGET, FAMILY_BB, "Exact held vendor media evidence",
                 recovery_only_unregistered=True),
    *(BoardVariant(profile.model.removeprefix("Antminer "), target, FAMILY_CV, "Signed management CPU model",
                   recovery_only_unregistered=True)
      for target, profile in S19_SERIES_RUNTIME_PROFILES.items()),
    BoardVariant("S19 Pro", "am2-s19pro", FAMILY_XIL, "lab-only"),
    BoardVariant("S19 Pro Hydro (120)", S19_PRO_HYDRO_120_TARGET, FAMILY_XIL, "Exact held vendor SD archive"),
    BoardVariant(
        "S17 Pro",
        "am2-s17p",
        FAMILY_XIL,
        "2026-08-27 armada: --s17-hybrid runtime lane admitted desk-side; "
        "SD trial + package-only sysupgrade + ramdisk-swap lab signposts; "
        "persistent install stays evidence-gap (no live unit)",
    ),
    BoardVariant(
        "S17+",
        "am2-s17plus",
        FAMILY_XIL,
        "2026-08-27 armada: board dir + defconfig + sysupgrade wrapper exist; "
        "stock signpost names SD trial + ramdisk-swap lab; installable=false",
    ),
    BoardVariant(
        "T17",
        "am2-t17",
        FAMILY_XIL,
        "2026-08-27 armada: board dir + defconfig + sysupgrade wrapper exist; "
        "stock signpost names SD trial + ramdisk-swap lab; installable=false",
    ),
    BoardVariant(
        "T17+",
        "am2-t17plus",
        FAMILY_XIL,
        "2026-08-27 armada: board dir + defconfig + sysupgrade wrapper exist; "
        "stock signpost names SD trial + ramdisk-swap lab; installable=false",
    ),
    BoardVariant("T19", "am2-t19", FAMILY_XIL, "denied"),
    BoardVariant(
        "S19k Pro",
        "am3-s19k",
        FAMILY_AML,
        f"{S19K_TRACK1_POOL_EVIDENCE} Persistent artifact is inspection-only.",
    ),
    BoardVariant("S19k Pro", "cv1835-s19kpro", FAMILY_CV, "Retained firmware evidence only."),
    BoardVariant("S19 XP", "am3-s19xp", FAMILY_AML, "rootfs-window lab"),
    BoardVariant("S19 XP", "cv1835-s19xp", FAMILY_CV, "Retained firmware evidence only."),
    BoardVariant("S19 XP+", S19_XP_PLUS_MANAGEMENT_TARGET, FAMILY_AML, "Signed management CPU model"),
    BoardVariant("S19 XP+", XP_PLUS_XILINX.target, FAMILY_XIL, "Signed BHB68707 Xilinx QEMU card",
                 recovery_only_unregistered=True),
    BoardVariant("S19 XP+", XP_PLUS_CVITEK.target, FAMILY_CV, "Signed BHB68707 Cortex-A53 QEMU card",
                 recovery_only_unregistered=True),
    BoardVariant("S19 (88)", S19_88_MANAGEMENT_TARGET, FAMILY_AML, "Signed management CPU model"),
    BoardVariant("S19 (126)", S19_126_MANAGEMENT_TARGET, FAMILY_AML, "Signed management CPU model"),
    BoardVariant("S19j+", S19J_PLUS_MANAGEMENT_TARGET, FAMILY_AML, "Signed management CPU model"),
    BoardVariant("S19j XP", "am3-s19jxp", FAMILY_AML, "rootfs-window lab (exact route target amlogic-s19jxp)"),
    BoardVariant("S19j Pro+", "am3-s19jproplus", FAMILY_AML, "rootfs-window lab"),
    BoardVariant("S21", "am3-s21", FAMILY_AML, "rootfs-window lab"),
    BoardVariant("S21", "cv1835-s21", FAMILY_CV, "classifier SKU; no matrix row", classifier_sku_only=True),
    BoardVariant("S21 Pro", "am3-s21pro", FAMILY_AML, "rootfs-window lab"),
    BoardVariant("S21 XP", "am3-s21xp", FAMILY_AML, "rootfs-window lab"),
    BoardVariant("S21e Hydro", S21E_HYDRO.target, FAMILY_XIL, "Authenticated FR-1.42 stock boot inputs"),
    BoardVariant("S21e Hydro", _S21E_HYDRO_AMLOGIC, FAMILY_AML, "Amlogic management identity"),
    BoardVariant("T21", "am3-t21", FAMILY_AML, "package recipe only; install denied"),
    BoardVariant(
        "T21",
        "t21-xil",
        FAMILY_XIL,
        "held Xilinx recovery donor only; no DCENT_OS install target",
        recovery_only_unregistered=True,
    ),
    BoardVariant("T21", "cv1835-t21", FAMILY_CV, "Retained firmware evidence only."),
)


def validate_swap_table(
    matrix_rows: Sequence[HardwareEnablementRow] | None = None,
) -> list[str]:
    """Return swap-table consistency problems (empty list = consistent).

    Every non-classifier entry must have an enablement-matrix row whose
    family matches the advisor family join; classifier-only entries must
    be CVitek. Fail-closed: callers should refuse to render a playbook
    built from an inconsistent table.
    """

    rows = tuple(matrix_rows) if matrix_rows is not None else load_enablement_matrix()
    by_target = {row.board_target: row for row in rows}
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for variant in _SWAP_TABLE:
        key = (variant.model, variant.board_target)
        if key in seen:
            problems.append(f"duplicate swap entry {key}")
        seen.add(key)
        if variant.classifier_sku_only:
            if variant.advisor_family != FAMILY_CV:
                problems.append(
                    f"classifier-only entry {variant.board_target} is not CVitek"
                )
            if variant.board_target in by_target:
                problems.append(
                    f"classifier-only entry {variant.board_target} unexpectedly has a matrix row"
                )
            continue
        if variant.recovery_only_unregistered:
            if (variant.advisor_family not in {FAMILY_XIL, FAMILY_BB}
                    and not (variant.advisor_family == FAMILY_CV
                             and (variant.board_target in S19_SERIES_RUNTIME_PROFILES or variant.board_target == XP_PLUS_CVITEK.target))):
                problems.append(
                    f"recovery-only entry {variant.board_target} has no supported held-media family"
                )
            if variant.board_target in by_target:
                problems.append(
                    f"recovery-only entry {variant.board_target} unexpectedly has a matrix row"
                )
            continue
        row = by_target.get(variant.board_target)
        if row is None:
            problems.append(f"swap entry {variant.board_target} missing from enablement matrix")
        elif row.family != _MATRIX_FAMILIES.get(variant.advisor_family):
            problems.append(
                f"swap entry {variant.board_target} family mismatch: "
                f"advisor={variant.advisor_family} matrix={row.family}"
            )
    return problems


def control_board_swap_options(
    board_target: str,
    matrix_rows: Sequence[HardwareEnablementRow] | None = None,
) -> list[dict[str, Any]]:
    """Same-model control boards and whether DCENT_OS may install on them.

    Never unique-picks: all variants of the model are returned, including
    the queried one, each with its honest authorization.
    """

    rows = tuple(matrix_rows) if matrix_rows is not None else load_enablement_matrix()
    by_target = {row.board_target: row for row in rows}
    matches = [v for v in _SWAP_TABLE if v.board_target == board_target]
    if not matches:
        return []
    model = matches[0].model
    options: list[dict[str, Any]] = []
    for variant in _SWAP_TABLE:
        if variant.model != model:
            continue
        row = by_target.get(variant.board_target)
        if row is not None:
            authorization = row.install_authorization
            installable = (
                row.persistent_update_allowed or row.external_media_write_allowed
            )
            matrix_backed = True
        elif variant.board_target in XP_PLUS_FIT_MODELS:
            authorization = "denied"
            installable = False
            matrix_backed = False
        elif variant.recovery_only_unregistered:
            authorization = "recovery_only"
            installable = False
            matrix_backed = False
        else:
            authorization = "family_denied"
            installable = False
            matrix_backed = False
        options.append(
            {
                "model": model,
                "board_target": variant.board_target,
                "family": variant.advisor_family,
                "install_authorization": authorization,
                **_tier_fields(authorization, row),
                "dcentos_installable": installable,
                "matrix_backed": matrix_backed,
                "notes": variant.notes,
            }
        )
    options.sort(key=lambda item: (not item["dcentos_installable"], item["family"]))
    return options


_NON_MATRIX_TIER_LABELS = {
    "recovery_only": "Not available (recovery only; no DCENT_OS build target)",
    "family_denied": "Not available (no DCENT_OS build for this board family)",
}


def _tier_fields(
    authorization: str, row: HardwareEnablementRow | None
) -> dict[str, Any]:
    """User-facing tier vocabulary (operator policy 2026-10-06).

    ``install_authorization`` keeps the truthful raw matrix value. The tier
    label renders it as Public beta / Lab preview / Developer preview, and
    ``installable_with_risk_ack`` says whether an artifact or media lane
    exists that the operator may use after acknowledging the warning with
    ``--accept-risk`` (an acknowledgement cannot create a missing build).
    """
    from dcent_toolbox.core.install_risk import tier_label

    if row is None:
        return {
            "install_tier_label": _NON_MATRIX_TIER_LABELS.get(
                authorization, tier_label(authorization)
            ),
            "installable_with_risk_ack": False,
        }
    has_persistent_artifact = row.artifact_kind in {"sysupgrade", "sdcard_payload"}
    if row.board_target == _S21E_HYDRO_AMLOGIC:
        # The generated experimental artifact kind can precede an exact writer.
        has_persistent_artifact = has_persistent_artifact and any(
            route.board_target == row.board_target and route.is_dcent_os_install
            and route.planner_outcome == "supported" and route.install_method
            for route in list_routes()
        )
    return {
        "install_tier_label": tier_label(authorization),
        "installable_with_risk_ack": bool(
            has_persistent_artifact
            or (
                row.external_media_mode != "none"
                and row.external_media_maturity != "not_implemented"
            )
        ),
    }


# ---------------------------------------------------------------------------
# Playbook assembly
# ---------------------------------------------------------------------------


def _routes_for_family(family: str, routes: Iterable[RouteInfo]) -> list[RouteInfo]:
    fact_families = _FACT_FAMILIES[family]
    rows = [r for r in routes if r.board_family in fact_families]
    rows.sort(key=lambda r: r.route_id)
    return rows


def _matrix_targets_for_family(
    family: str, matrix_rows: Sequence[HardwareEnablementRow]
) -> list[HardwareEnablementRow]:
    matrix_family = _MATRIX_FAMILIES[family]
    rows = [row for row in matrix_rows if row.family == matrix_family]
    rows.sort(key=lambda r: r.board_target)
    return rows


def _readiness_for_family(family: str) -> list[FlashReadinessRow]:
    fact_families = _FACT_FAMILIES[family]
    rows = [
        row
        for row in build_flash_readiness()
        if row.board_family in fact_families
        and row.model.lower().startswith("antminer")
    ]
    rows.sort(key=lambda r: r.board_target)
    return rows


def _expected_artifacts(row: FlashReadinessRow) -> list[str]:
    return [name for name in row.artifacts if name]


def _install_path_row(route: RouteInfo) -> dict[str, Any]:
    return {
        "route_id": route.route_id,
        "route_class": route.route_class,
        "source_firmware": route.source_firmware,
        "board_target": route.board_target,
        "planner_outcome": route.planner_outcome,
        "install_method": route.install_method or "",
        "proof_scope": route.proof_scope,
        "guidance": route.route_choice_guidance,
        "first_step": route.recovery_first_step,
    }


def _install_authorized_matrix_targets(
    family: str, matrix_rows: Sequence[HardwareEnablementRow]
) -> list[str]:
    return [
        row.board_target
        for row in _matrix_targets_for_family(family, matrix_rows)
        if row.persistent_update_allowed or row.external_media_write_allowed
    ]


def build_family_playbook(
    family: str,
    *,
    matrix_rows: Sequence[HardwareEnablementRow] | None = None,
    routes: Iterable[RouteInfo] | None = None,
) -> dict[str, Any]:
    """Build the offline access+install playbook for one board family."""

    if family not in ADVISOR_FAMILIES:
        raise ValueError(
            f"unknown board family {family!r}; expected one of {', '.join(ADVISOR_FAMILIES)}"
        )
    matrix = tuple(matrix_rows) if matrix_rows is not None else load_enablement_matrix()
    route_rows = list(routes) if routes is not None else list_routes()

    readiness = _readiness_for_family(family)
    playbook: dict[str, Any] = {
        "family": family,
        "label": {
            FAMILY_XIL: "XIL — Xilinx Zynq (AM1 S9-class / AM2 S17-S19-class)",
            FAMILY_BB: "BB — BeagleBone Black AM335x (BB18 S19j/S19j Pro)",
            FAMILY_AML: "AML — Amlogic A113D (S19j/S19k/S19XP/S21/T21-class)",
            FAMILY_CV: "CV — CVitek CV1835 (C88/CB8/CB4 S19k Pro/S21/S19XP-class)",
        }[family],
        "stock_ssh_state": _STOCK_SSH_STATE[family],
        "ssh_access_ladder": [step.to_dict() for step in _LADDERS[family]()],
        "install_paths": [
            _install_path_row(route) for route in _routes_for_family(family, route_rows)
        ],
        "dcentos_package_targets": [
            {
                "board_target": row.board_target,
                "install_authorization": row.install_authorization,
                **_tier_fields(row.install_authorization, row),
                "artifact_kind": row.artifact_kind,
                "update_mechanism": row.update_mechanism,
                "public_beta_install": row.public_beta_install,
                "persistent_update_allowed": row.persistent_update_allowed,
                "external_media_write_allowed": row.external_media_write_allowed,
            }
            for row in _matrix_targets_for_family(family, matrix)
        ],
        "install_authorized_targets": _install_authorized_matrix_targets(family, matrix),
        "flash_readiness": [
            {
                "model": row.model,
                "board_target": row.board_target,
                "verdict": row.verdict,
                "toolbox_state": row.toolbox_state,
                "sdcard_state": row.sdcard_state,
                "sdcard_preview": (
                    row.sdcard_commands[0]
                    if row.sdcard_state == SDCARD_STATE_NATIVE_MODEL_QUALIFIED else ""
                ),
                "proof_ceiling": row.proof_ceiling,
                "expected_artifacts": _expected_artifacts(row),
                "blockers": list(row.blockers),
            }
            for row in readiness
        ],
        "blocked_lanes": [lane.to_dict() for lane in _BLOCKED_LANES[family]],
        "dcentos_side": dict(_DCENTOS_SIDE[family]),
    }
    if family == FAMILY_CV:
        playbook["swap_options"] = control_board_swap_options("cv1835-s19jpro", matrix)
    return playbook


def build_advisor_report(
    families: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Full offline advisor envelope (one playbook per family)."""

    swap_problems = validate_swap_table()
    requested = list(families) if families else list(ADVISOR_FAMILIES)
    for family in requested:
        if family not in ADVISOR_FAMILIES:
            raise ValueError(
                f"unknown board family {family!r}; expected one of {', '.join(ADVISOR_FAMILIES)}"
            )
    matrix = load_enablement_matrix()
    routes = list_routes()
    playbooks = [
        build_family_playbook(family, matrix_rows=matrix, routes=routes)
        for family in requested
    ]
    return {
        "schema_version": ADVISOR_SCHEMA_VERSION,
        "kind": "board_install_advisor",
        "device_contact": "none",
        "advisor_authorizes_execution": False,
        "advisor_emits_execution_commands": False,
        "plan_only": True,
        "families": playbooks,
        "swap_table_consistent": not swap_problems,
        "swap_table_problems": swap_problems,
        "next_steps": [
            "dcent doctor <ip>  # canonical read-only first step",
            "dcent fingerprint <ip>  # observe the control-board family (model alone is ambiguous)",
            "dcent install <ip> --plan  # proof-ladder install plan for the observed board",
        ],
    }


def _stock_recovery_preview(board_target: str, artifacts: Sequence[str]) -> dict[str, Any]:
    if board_target in DATED_AMLOGIC_STOCK_RECOVERY_TARGETS:
        releases = dated_amlogic_stock_recovery_previews(board_target)
        return {
            "board_target": board_target,
            "source_artifacts": [release["source_artifact"] for release in releases],
            "releases": releases,
            "scope": (
                "Local custody of a release-pinned stock web-upgrade BMU. Stock issuer trust, "
                "resident loader acceptance, and physical recovery remain unverified."
            ),
        }
    sources = [artifact for artifact in artifacts if artifact.endswith(".bmu")]
    if len(sources) != 1:
        raise ValueError(f"{board_target} requires one exact stock recovery BMU")
    folder = f"./{board_target}-stock-recovery"
    prepare = (
        f"dcent amlogic-route --prepare-stock-recovery {quote(sources[0])} "
        f"--expect-stock-board {board_target} --output {folder}"
    )
    return {
        "board_target": board_target,
        "source_artifacts": sources,
        "plan_command": f"{prepare} --dry-run",
        "resume_plan_command": f"{prepare} --resume-stock-recovery --dry-run",
        "verify_command": f"dcent amlogic-route --verify-stock-recovery {folder} --expect-stock-board {board_target}",
        "scope": (
            "Local custody of the exact stock web-upgrade BMU. Stock issuer trust, "
            "resident loader acceptance, and physical recovery remain unverified."
        ),
    }


def _cv1835_stock_boot_input_preview() -> dict[str, Any]:
    from dcent_toolbox.core.cv1835_overlay_author import CV1835_STOCK_DONORS

    profile = CV1835_S21_PLUS_HYDRO
    source = PurePosixPath(CV1835_STOCK_DONORS[profile.target].donor_rel).name
    inputs = f"--board-target {profile.target} --stock-bmu {quote(source)}"
    output = f"--directory ./{profile.target}-stock-boot"
    return {
        "board_target": profile.target,
        "source_artifacts": [source],
        "stock_subtype": profile.subtype,
        "plan_command": f"dcent sdcard boot-inputs inspect {inputs}",
        "export_command": f"dcent sdcard boot-inputs export {inputs} {output}",
        "verify_command": f"dcent sdcard boot-inputs verify {inputs} {output}",
        "resume_command": f"dcent sdcard boot-inputs resume {inputs} {output}",
        "model_commands": list(cvitek_model_commands(profile.target)),
        "proof_ceiling": (
            "Authenticated ordinary Cvitek February 2025 stock boot roles, including the pinned stock p3 "
            "input for the offline Cvitek package author. FIT signer admission and physical SD boot remain unverified."
        ),
    }


def _s19_pro_hydro_120_held_sd() -> dict[str, Any]:
    profile = HELD_XILINX_MEDIA[S19_PRO_HYDRO_120_ARCHIVE_TARGET]
    return {
        "archive_target": profile.board_target,
        "archive_name": PurePosixPath(profile.relative_path).name,
        "archive_sha256": profile.sha256,
        "analysis_command": f"dcent recovery xilinx-held {profile.board_target} --json",
        "scope": "Exact HHB30601 held vendor SD archive metadata. Issuer-verified stock inputs require an exact source.",
    }


def advisor_report_for_board_target(board_target: str) -> dict[str, Any]:
    """Advisor envelope scoped to one exact board target."""

    if board_target == "amlogic-t21":
        board_target = "am3-t21"
    matrix = load_enablement_matrix()
    row = next((r for r in matrix if r.board_target == board_target), None)
    management_model = S19_AMLOGIC_MANAGEMENT_MODELS.get(board_target)
    bb_reference_model = board_target in BB_REFERENCE_MODELS
    xp_plus_fit = board_target in XP_PLUS_FIT_MODELS
    cv_development_model = board_target in CVITEK_MODEL_LINEAGE or board_target == s19k_reference.CVITEK_TARGET
    stock_family = FAMILY_XIL
    if board_target in CV1835_STOCK_BOOT_INPUT_TARGETS:
        stock_family = FAMILY_CV
    elif board_target in BB_STOCK_BOOT_INPUT_TARGETS:
        stock_family = FAMILY_BB
    elif board_target in AML_S19_STOCK_INPUT_TARGETS:
        stock_family = FAMILY_AML
    stock_inputs = (_cv1835_stock_boot_input_preview() if board_target == CV1835_S21_PLUS_HYDRO.target
                    else stock_boot_input_preview(board_target))
    recovery_variant = next(
        (
            variant
            for variant in _SWAP_TABLE
            if variant.board_target == board_target and variant.recovery_only_unregistered
        ),
        None,
    )
    if (row is None and recovery_variant is None and stock_inputs is None and management_model is None
            and not bb_reference_model and not cv_development_model):
        raise ValueError(
            f"unknown board target {board_target!r}; run `dcent board-advisor --list-families` "
            "and select by family, or use `dcent controlboard-route --list-targets`"
        )
    if management_model is not None:
        family = FAMILY_AML
    elif bb_reference_model:
        family = FAMILY_BB
    elif cv_development_model:
        family = FAMILY_CV
    elif stock_inputs is not None:
        family = stock_family
    elif recovery_variant is not None:
        family = recovery_variant.advisor_family
    else:
        family = next(
            (key for key, value in _MATRIX_FAMILIES.items() if value == row.family),
            None,
        )
    if family is None:
        raise ValueError(
            f"board target {board_target!r} has no advisor playbook"
        )
    playbook = build_family_playbook(family, matrix_rows=matrix)
    playbook["board_target"] = board_target
    playbook["swap_options"] = control_board_swap_options(board_target, matrix)
    if family in {FAMILY_XIL, FAMILY_AML}:
        from dcent_toolbox.core.installer import external_media_inspection_hint

        hint = external_media_inspection_hint(board_target.partition("-")[0], board_target)
        if hint:
            playbook["external_media_inspection_hint"] = hint
    native_sd = next(
        (entry for entry in playbook["flash_readiness"]
         if entry["board_target"] == board_target and entry["sdcard_preview"]),
        None,
    )
    if native_sd is not None:
        playbook["signed_native_sd"] = {
            "plan_command": native_sd["sdcard_preview"],
            "proof_ceiling": native_sd["proof_ceiling"],
        }
    stock_inputs_only = stock_inputs is not None and board_target != CV1835_S19J_PRO.target and (
        row is None or not (row.persistent_update_allowed or row.external_media_write_allowed)
    ) and (management_model is None or board_target not in AML_S19_STOCK_INPUT_TARGETS)
    if stock_inputs is not None:
        playbook["stock_boot_inputs"] = stock_inputs
    if board_target == S23E_U2H_TARGET:
        playbook["signed_s23e_model"] = {"commands": list(S23E_MODEL_COMMANDS), "proof_ceiling": S23E_MODEL_PROOF_CEILING}
    if cv_development_model:
        playbook["signed_cvitek_model"] = _cvitek_development_model_preview(board_target)
    if board_target in (T21_ZYNQ_REFERENCE_TARGET, s19k_reference.ZYNQ_TARGET, S19J_XP_ZYNQ_REFERENCE_TARGET):
        playbook["signed_zynq_model"] = {"commands": stock_inputs["model_commands"],
                                         "proof_ceiling": stock_inputs["proof_ceiling"]}
    cv_s19_series_model = board_target in S19_SERIES_RUNTIME_PROFILES or cv_development_model
    if ((stock_inputs_only and board_target != "am3-t21") or board_target == BB_S19J_PRO_PLUS_TARGET
            or cv_s19_series_model or bb_reference_model or xp_plus_fit):
        surface = "stock boot inputs" if stock_inputs_only else "held vendor media"
        if cv_s19_series_model:
            surface = "signed management CPU model"
        if bb_reference_model or xp_plus_fit:
            surface = "signed volatile CPU model"
        playbook["label"] = f"{family.upper()} — {board_target} {surface}"
        playbook["stock_ssh_state"] = (
            "not needed for local boot-input preparation" if stock_inputs_only else "local ordinary-file evidence"
        )
        playbook["ssh_access_ladder"] = []
        playbook["install_paths"] = []
        playbook["install_authorized_targets"] = []
        for section in ("dcentos_package_targets", "flash_readiness"):
            playbook[section] = [entry for entry in playbook[section] if entry["board_target"] == board_target]
        playbook["blocked_lanes"] = []
        playbook["dcentos_side"] = {}
        if board_target == CV1835_S21_PLUS_HYDRO.target:
            playbook["dcentos_side"] = {
                "build_targets": [],
                "artifact": "Offline Cvitek package author and rehearsal using the authenticated stock p3 input.",
                "signed_beta_artifacts": [],
                "gaps": ["Cvitek resident-loader admission and physical SD boot, write and recovery."],
            }
    stock_recovery = None
    if board_target in DATED_AMLOGIC_STOCK_RECOVERY_TARGETS or board_target in S23_STOCK_RECOVERY_TARGETS:
        matches = [entry for entry in playbook["flash_readiness"] if entry["board_target"] == board_target]
        if len(matches) != 1:
            raise ValueError(f"Missing exact stock recovery evidence for {board_target}")
        exact = matches[0]
        stock_recovery = _stock_recovery_preview(board_target, exact["expected_artifacts"])
        playbook.update(
            label=f"AML — {exact['model']} stock recovery",
            stock_recovery=stock_recovery,
            stock_ssh_state="not needed for local stock recovery kit preparation",
            ssh_access_ladder=[],
            install_paths=[],
            install_authorized_targets=[],
            dcentos_package_targets=[],
            flash_readiness=matches,
            blocked_lanes=[],
            dcentos_side={},
        )
        playbook.pop("external_media_inspection_hint", None)
        playbook.pop("signed_native_sd", None)
        if model_media := AMLOGIC_FIT_MODELS.get(board_target):
            playbook[model_media["advisor_key"]] = {
                "commands": list(model_media["commands"]),
                "boot_bundle_commands": list(model_media["boot_bundle_commands"]),
                "proof_ceiling": model_media["proof_ceiling"],
            }
    if management_model is not None:
        matches = [entry for entry in playbook["flash_readiness"] if entry["board_target"] == board_target]
        if len(matches) != 1:
            raise ValueError(f"Missing exact signed management model evidence for {board_target}")
        model_name = matches[0]["model"]
        if board_target == S19_XP_PLUS_MANAGEMENT_TARGET:
            model_name += " air"
        playbook.update(
            label=f"AML — {model_name} management model",
            signed_management_model=dict(management_model),
            stock_ssh_state="local management-model verification",
            ssh_access_ladder=[],
            install_paths=[],
            install_authorized_targets=[],
            dcentos_package_targets=[],
            flash_readiness=matches,
            swap_options=[],
            blocked_lanes=[],
            dcentos_side={},
        )
        playbook.pop("external_media_inspection_hint", None)
        playbook.pop("signed_native_sd", None)
    if board_target == S19_PRO_HYDRO_120_TARGET:
        playbook.update(
            label="XIL — Antminer S19 Pro Hydro (120) held SD archive",
            held_vendor_sd=_s19_pro_hydro_120_held_sd(),
            stock_ssh_state="local held archive verification",
            ssh_access_ladder=[],
            install_paths=[],
            install_authorized_targets=[],
            dcentos_package_targets=[],
            flash_readiness=[entry for entry in playbook["flash_readiness"]
                             if entry["board_target"] == S19_PRO_HYDRO_120_ARCHIVE_TARGET],
            swap_options=[],
            blocked_lanes=[],
            dcentos_side={},
        )
        playbook.pop("external_media_inspection_hint", None)
        playbook.pop("signed_native_sd", None)
    if board_target == "am3-t21":
        model_media = AMLOGIC_FIT_MODELS[board_target]
        playbook[model_media["advisor_key"]] = model_media
        # This exact-target report must not inherit the AML family's S19/S21
        # rootfs-window contracts. T21 has an OEM recovery ZIP preview and
        # still needs physical storage geometry and rollback evidence.
        playbook["ssh_access_ladder"] = [
            {
                "step": 1,
                "kind": "offline",
                "name": "Inspect the original Bitmain T21 Amlogic recovery ZIP",
                "plan_command": "dcent recovery t21-amlogic-inspect --source t21-flash-card-aml.zip",
                "execution_gates": "",
                "state": "evidence-only",
                "applies_to": "exact am3-t21 / AMLCtrl_BHB6870X observations",
                "notes": (
                    "Verify the original Bitmain ZIP and inspect its recovery roles and erase/reboot "
                    "declarations. Physical storage, boot selection, and rollback require separate evidence."
                ),
            }
        ]
        playbook["install_paths"] = [
            path
            for path in playbook["install_paths"]
            if path["board_target"] == "amlogic-t21"
            and path["planner_outcome"] == "evidence-gap"
            and not path["install_method"]
        ]
        for path in playbook["install_paths"]:
            path["guidance"] = (
                "No T21 install route exists; retain this row only as an explicit "
                "evidence-gap refusal."
            )
            path["first_step"] = (
                "Collect controller, storage, boot-selection, and rollback evidence offline."
            )
        playbook["dcentos_package_targets"] = [
            target
            for target in playbook["dcentos_package_targets"]
            if target["board_target"] == board_target
        ]
        playbook["install_authorized_targets"] = []
        playbook["flash_readiness"] = [
            readiness
            for readiness in playbook["flash_readiness"]
            if readiness["board_target"] == "amlogic-t21"
        ]
        playbook["blocked_lanes"] = [
            {
                "lane": "T21 persistent install, update, and recovery",
                "reason": (
                    "No T21-specific storage geometry, boot-selection contract, writer, "
                    "or rollback procedure is evidenced."
                ),
                "workaround": (
                    "Keep the package recipe offline and use only read-only identity/evidence "
                    "collection until those contracts are reconstructed and reviewed."
                ),
            }
        ]
        playbook["dcentos_side"] = {
            "build_targets": [],
            "artifact": "Signed DCENT_OS Amlogic development SD and authenticated T21 stock inputs",
            "signed_beta_artifacts": [],
            "gaps": [
                "exact T21 NAND/eMMC geometry and boot-selection contract",
                "exact T21 recovery and rollback procedure",
                "an independently reviewed T21 writer and live validation plan",
            ],
        }
    elif board_target == "t21-xil":
        playbook["signed_zynq_model"] = {"commands": stock_inputs["model_commands"],
                                         "proof_ceiling": stock_inputs["proof_ceiling"]}
        playbook["ssh_access_ladder"] = [
            {
                "step": 1,
                "kind": "offline",
                "name": "Verify held T21 Xilinx recovery donor",
                "plan_command": "dcent recovery xilinx am2-xil-t21 --json",
                "execution_gates": "",
                "state": "recovery-evidence-only",
                "applies_to": "exact t21-xil held recovery artifact",
                "notes": (
                    "Verify the exact recovery donor before beginning an offline stock inspection."
                ),
            }
        ]
        playbook["install_paths"] = []
        playbook["dcentos_package_targets"] = []
        playbook["install_authorized_targets"] = []
        playbook["flash_readiness"] = [
            readiness
            for readiness in playbook["flash_readiness"]
            if readiness["board_target"] == "t21-xil"
        ]
        playbook["blocked_lanes"] = [
            {
                "lane": "T21 Xilinx DCENT_OS install and runtime",
                "reason": (
                    "The controller needs a physical boot and rollback witness and a qualified mining runtime."
                ),
                "workaround": "Use the signed development SD for offline preparation, boot and DATA recovery tests.",
            }
        ]
        playbook["dcentos_side"] = {
            "build_targets": [],
            "artifact": "Signed DCENT_OS Zynq development SD and authenticated vendor recovery inputs",
            "signed_beta_artifacts": [],
            "gaps": [
                "registered T21 Xilinx board descriptor and controller contract",
                "DCENT_OS install, rollback, and runtime evidence",
            ],
        }
    if management_model is not None:
        next_steps = [management_model[key] for key in ("verify_command", "prepare_command") if key in management_model]
    elif board_target == S19_PRO_HYDRO_120_TARGET:
        next_steps = [playbook["held_vendor_sd"]["analysis_command"]]
    elif stock_recovery:
        next_steps = [
            release[key]
            for release in stock_recovery.get("releases", (stock_recovery,))
            for key in ("plan_command", "prepare_command", "resume_plan_command", "verify_command")
            if key in release
        ]
        if model_verifier := S21_MANAGEMENT_MODEL_VERIFIERS.get(board_target):
            next_steps.append(model_verifier)
        if model_media := AMLOGIC_FIT_MODELS.get(board_target):
            next_steps.extend(model_media["commands"])
            next_steps.extend(model_media["boot_bundle_commands"])
    elif stock_inputs_only:
        next_steps = [
            stock_inputs[key] for key in ("plan_command", "inspect_command", "export_command", "verify_command", "resume_command")
            if key in stock_inputs
        ]
        next_steps.extend(bb_model_commands(board_target))
        next_steps.extend(stock_inputs.get("model_commands", ()))
        if board_target == "am3-t21":
            next_steps.append("dcent recovery t21-amlogic-inspect --source t21-flash-card-aml.zip")
        if model_media := AMLOGIC_FIT_MODELS.get(board_target):
            next_steps.extend(model_media["commands"])
            next_steps.extend(model_media["boot_bundle_commands"])
        if board_target == S23E_U2H_TARGET:
            next_steps.extend(S23E_MODEL_COMMANDS)
    elif board_target == BB_S19J_PRO_PLUS_TARGET:
        exact, = (entry for entry in build_flash_readiness() if entry.board_target == board_target)
        next_steps = [exact.sdcard_commands[0]]
    elif cv_s19_series_model or bb_reference_model or xp_plus_fit:
        exact, = (entry for entry in build_flash_readiness() if entry.board_target == board_target)
        next_steps = list(exact.next_steps)
    else:
        next_steps = [
            "dcent doctor <ip>  # canonical read-only first step",
            (
                "dcent fingerprint <ip>  # retain exact T21 controller evidence; "
                "no install route is authorized"
                if board_target in {"am3-t21", "t21-xil"}
                else "dcent install <ip> --plan  # proof-ladder install plan"
            ),
        ]
    swap_problems = validate_swap_table(matrix)
    return {
        "schema_version": ADVISOR_SCHEMA_VERSION,
        "kind": "board_install_advisor",
        "device_contact": "none",
        "advisor_authorizes_execution": False,
        "advisor_emits_execution_commands": False,
        "plan_only": True,
        "families": [playbook],
        "swap_table_consistent": not swap_problems,
        "swap_table_problems": swap_problems,
        "next_steps": next_steps,
    }


def _advisor_model_key(model: str) -> str:
    token = (model or "").strip().lower().removeprefix("antminer ")
    if token in {"u3 s21e xp hydro", "u3s21exphydro"}:
        return "u3s21exph"
    if token in {"s23 hyd", "s23 hyd."}:
        return "s23 hydro"
    # Braiins lists S19J88 for the BHB42801 retail S19 (88); its NoPic row is separate.
    if token in {"s19 88", "s19 88t", "s19-88", "s19j88", "s19j 88"}:
        return "s19 (88)"
    if token == "s19j126nopic":
        return "s19 (126)"
    if token == "s19j pro+ nopic":
        return "s19j pro plus nopic"
    if token in {"s19k pro nopic (bhb56902)", "s19k pro nopic (bhb56902, bhb56903, bhb56907)"}:
        return "s19k pro nopic"
    if token in {"s19j pro a", "s19jpro-a"}:
        return "s19j pro-a"
    if token == "s19j plus":
        return "s19j+"
    if token in {"s21imm", "s21 imm", "s21 imm.", "s21 (immersion)"}:
        return "s21 immersion"
    if token in {"s21xpimm", "s21 xp imm", "s21 xp imm.", "s21 xp (immersion)"}:
        return "s21 xp immersion"
    if token == "s21 plus":
        return "s21+"
    if token in {"s19 xp hyd", "s19 xp hyd."}:
        return "s19 xp hydro"
    if token == "s19 xp+ air":
        return "s19 xp+"
    if token == "s19 pro hydro 120":
        return "s19 pro hydro (120)"
    if token in {"s19 pro plus hydro", "s19 pro+ hyd", "s19 pro+ hyd."}:
        return "s19 pro+ hydro"
    if token in {"s21+ hyd", "s21+ hyd."}:
        return "s21+ hydro"
    if token in {"s21+ hyd hv", "s21+ hyd. hv"}:
        return "s21+ hydro hv"
    if token in {"s21 xp hyd hv", "s21 xp hyd. hv"}:
        return "s21 xp hydro hv"
    if token in {"s21e hyd", "s21e hyd.", "s21e xp hyd", "s21e xp hyd."}:
        return token.rstrip(".") + "ro"
    return token


def _cvitek_development_model_preview(board_target: str) -> dict[str, Any]:
    if board_target == s19k_reference.CVITEK_TARGET:
        return {"commands": list(cvitek_model_commands(board_target)),
                "model_reference": s19k_reference.model_reference("cv1835-s19kpro-nopic"),
                "proof_ceiling": "Signed BHB56902- development model and authenticated BHB56902 Cvitek boot inputs"}
    return {"commands": list(cvitek_model_commands(board_target)), "product_stock_lineage": CVITEK_MODEL_LINEAGE[board_target],
            "proof_ceiling": (CVITEK_U3_MODEL_SCOPE if board_target == CVITEK_U3_TARGET else
                              "Authenticated Cvitek stock kernel and signed Cortex-A53 development media. Physical SD boot remains unverified.")}


def advisor_families_for_model(model: str) -> list[dict[str, Any]]:
    """All control boards a miner model shipped on (never unique-picks)."""

    token = _advisor_model_key(model)
    variants = [v for v in _SWAP_TABLE if _advisor_model_key(v.model) == token]
    readiness = [
        row for row in build_flash_readiness()
        if _advisor_model_key(row.model) == token
        or (token == "s19k pro nopic" and row.board_target == BB_S19K_PRO.target)
    ]
    signed_sd = {
        row.board_target: row for row in readiness
        if row.sdcard_state == SDCARD_STATE_NATIVE_MODEL_QUALIFIED
    }
    stock_inputs = {}
    stock_recovery = {}
    for row in readiness:
        if preview := stock_boot_input_preview(row.board_target, rows=(row,)):
            stock_inputs[row.board_target] = preview
        if row.board_target in DATED_AMLOGIC_STOCK_RECOVERY_TARGETS or row.board_target in S23_STOCK_RECOVERY_TARGETS:
            stock_recovery[row.board_target] = _stock_recovery_preview(row.board_target, row.artifacts)
    cv = CV1835_S21_PLUS_HYDRO
    if token == _advisor_model_key(cv.merge.board_label):
        preview = _cv1835_stock_boot_input_preview()
        stock_inputs[cv.target] = preview
        if all(variant.board_target != cv.target for variant in variants):
            variants.append(BoardVariant("S21+ Hydro", cv.target, FAMILY_CV, "Authenticated stock boot inputs"))
    management_targets = S19_AMLOGIC_MANAGEMENT_MODELS.keys() & {row.board_target for row in readiness}
    bb_model = next((row for row in readiness if row.board_target in BB_REFERENCE_MODELS), None)
    if bb_model is not None:
        variants.append(BoardVariant(bb_model.model.removeprefix("Antminer "), bb_model.board_target,
                                     FAMILY_BB, bb_model.install_path_class))
    if signed_sd or stock_inputs or stock_recovery or management_targets:
        known = {variant.board_target for variant in variants}
        if "am3-t21" in known:
            known.add("amlogic-t21")
        # These previews augment the established roster without adding related aliases.
        existing_only = {"am3-bb-s19j", "am3-bb-s19jpro", BB_S19J_PRO_PIC.target,
                         AML_S19J_PRO_PIC.target, CV1835_S19J_PRO.target, ZYNQ_S19J_PRO_PIC.target}
        join_related_rows = signed_sd or stock_recovery or management_targets or stock_inputs.keys() - existing_only
        for row in readiness:
            if row.board_target in known or (not join_related_rows and row.board_target not in stock_inputs):
                continue
            family = next((key for key, values in _FACT_FAMILIES.items() if row.board_family in values), None)
            if family is not None:
                variants.append(BoardVariant(row.model.removeprefix("Antminer "), row.board_target,
                                             family, row.install_path_class))
                known.add(row.board_target)
    if not variants:
        raise ValueError(
            f"model {model!r} is not in the control-board swap table; run "
            "`dcent controlboard-route --list-targets` for the full roster"
        )
    matrix = load_enablement_matrix()
    by_target = {row.board_target: row for row in matrix}
    xp_plus_fit = {row.board_target: row for row in readiness if row.board_target in XP_PLUS_FIT_MODELS}
    ambiguous = len({v.advisor_family for v in variants}) > 1
    out: list[dict[str, Any]] = []
    for variant in sorted(variants, key=lambda v: (v.advisor_family, v.board_target)):
        row = by_target.get(variant.board_target)
        authorization = (
            row.install_authorization
            if row
            else "denied"
            if variant.board_target in management_targets or variant.board_target in BB_REFERENCE_MODELS
            or variant.board_target in xp_plus_fit or variant.board_target in CVITEK_MODEL_LINEAGE
            or variant.board_target in (T21_ZYNQ_REFERENCE_TARGET, s19k_reference.ZYNQ_TARGET, s19k_reference.CVITEK_TARGET,
                                        S19J_XP_ZYNQ_REFERENCE_TARGET)
            else "recovery_only"
            if variant.recovery_only_unregistered
            else "family_denied"
        )
        entry = {
            "model": variant.model,
            "board_target": variant.board_target,
            "family": variant.advisor_family,
            "ambiguous_model": ambiguous,
            "install_authorization": authorization,
            **_tier_fields(authorization, row),
            "dcentos_installable": bool(
                row and (row.persistent_update_allowed or row.external_media_write_allowed)
            ),
            "notes": variant.notes,
        }
        if native := signed_sd.get(variant.board_target):
            entry["signed_native_sd"] = {
                "plan_command": native.sdcard_commands[0],
                "proof_ceiling": native.proof_ceiling,
            }
            entry["notes"] = native.install_path_class
        if bb_model is not None and variant.board_target == bb_model.board_target:
            entry["signed_bbctrl_model"] = {
                "commands": list(bb_model_commands(bb_model.board_target)),
                "hashboard_selectors": [profile.hashboard for profile in BB_REFERENCE_MODELS[bb_model.board_target]],
                "proof_ceiling": bb_model.proof_ceiling,
            }
        if fit_model := xp_plus_fit.get(variant.board_target):
            entry["signed_xp_plus_fit_model"] = {"commands": list(fit_model.source_inspection_commands
                                                                  or fit_model.sdcard_commands),
                                                 "proof_ceiling": fit_model.proof_ceiling}
        if preview := stock_inputs.get(variant.board_target):
            entry["stock_boot_inputs"] = preview
            if variant.board_target in (T21_ZYNQ_REFERENCE_TARGET, s19k_reference.ZYNQ_TARGET, S19J_XP_ZYNQ_REFERENCE_TARGET):
                entry["signed_zynq_model"] = {"commands": preview["model_commands"],
                                               "proof_ceiling": preview["proof_ceiling"]}
        if variant.board_target in CVITEK_MODEL_LINEAGE or variant.board_target == s19k_reference.CVITEK_TARGET:
            entry["signed_cvitek_model"] = _cvitek_development_model_preview(variant.board_target)
        if variant.board_target == S23E_U2H_TARGET:
            entry["signed_s23e_model"] = {"commands": list(S23E_MODEL_COMMANDS), "proof_ceiling": S23E_MODEL_PROOF_CEILING}
        if preview := stock_recovery.get(variant.board_target):
            entry["stock_recovery"] = preview
        if model_media := AMLOGIC_FIT_MODELS.get(variant.board_target):
            entry[model_media["advisor_key"]] = {
                "commands": list(model_media["commands"]),
                "boot_bundle_commands": list(model_media["boot_bundle_commands"]),
                "proof_ceiling": model_media["proof_ceiling"],
            }
        if management_model := S19_AMLOGIC_MANAGEMENT_MODELS.get(variant.board_target):
            entry["signed_management_model"] = dict(management_model)
            entry["installable_with_risk_ack"] = False
        if variant.board_target == S19_PRO_HYDRO_120_TARGET:
            entry["held_vendor_sd"] = _s19_pro_hydro_120_held_sd()
        out.append(entry)
    return out


__all__ = [
    "ADVISOR_FAMILIES",
    "ADVISOR_SCHEMA_VERSION",
    "AccessStep",
    "BlockedLane",
    "BoardVariant",
    "advisor_families_for_model",
    "advisor_report_for_board_target",
    "build_advisor_report",
    "build_family_playbook",
    "control_board_swap_options",
    "validate_swap_table",
]
