# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Whatsminer (MicroBT) stock->DCENT_OS install avenues — typed scoreboard.

North Star question this module answers honestly, for every Whatsminer
control-board generation the held RE corpus covers: **"a customer is
running MicroBT stock firmware (or the incumbent third-party firmware)
— by which lane could DCENT_Toolbox install DCENT_OS, and which single
named piece is missing?"**

Design contract (mirrors ``core/stock_ota_coverage.py``):

* **Typed from the held corpus.** Every row cites the knowledge-base /
  ``dcentos-whatsminer`` project docs that prove it. No live miner is
  contacted; no lab device identity is embedded here.
* **Honest states.** No row claims an executable install. The best rows
  say the lane SHAPE is industry-proven (MicroBT's own SD program, and
  the incumbent third-party SD kit flashing a full custom firmware on
  the same board class) while the DCENT_OS build itself is pending
  firmware-project phases 0-4.
* **Precedent is not authority.** Industry precedent proves the rails
  accept third-party content; it grants DCENT nothing and none of it is
  copied into shipping code.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

WM_SCHEMA_VERSION = 1

# --- control-board generations (held corpus) -------------------------------
BOARD_CB6_H616 = "cb6-h616"
BOARD_CB_H6OS = "cb-h6os"
BOARD_BT1000 = "bt1000-h3-zynq"

# --- lane kinds -------------------------------------------------------------
LANE_EXTERNAL_MEDIA = "external_media"
LANE_NETWORK_API = "network_api"
LANE_SERIAL_CONSOLE = "serial_console"
LANE_USB_BOOT = "usb_boot"
LANE_SOURCE_DIALECT = "source_dialect"

# --- honest states (no ordering claim; grouped in the summary) --------------
STATE_BUILD_PENDING = "lane_shape_proven_build_pending"
STATE_CONTAINER_PENDING = "auth_solved_container_pending"
STATE_PHASE0_PREREQ = "phase0_prerequisite"
STATE_UNPROVEN = "unproven_pending_phase0"
STATE_REMOVED = "removed_on_current_stock"
STATE_SOURCE_TYPED = "source_dialect_typed"
STATE_NO_BUILD_TARGET = "research_decoded_no_build_target"

_STATE_LABELS = {
    STATE_BUILD_PENDING: (
        "Lane shape industry-proven on this board class — DCENT_OS build "
        "pending firmware phases 0-3"
    ),
    STATE_CONTAINER_PENDING: (
        "Network auth solved (BTMiner V2/V3) — an updater-accepted "
        "container is the named missing piece"
    ),
    STATE_PHASE0_PREREQ: (
        "Prerequisite witness, not a customer lane (Phase 0 UART recon)"
    ),
    STATE_UNPROVEN: "Vector typed but unproven until the Phase 0 witness",
    STATE_REMOVED: "Present only on older firmware generations",
    STATE_SOURCE_TYPED: "Typed source dialect — install-over gates on the same build",
    STATE_NO_BUILD_TARGET: (
        "Containers decoded in the corpus — no DCENT_OS build target "
        "(firmware-project scope decision, not a toolbox gap)"
    ),
}

_PRECEDENT_NOT_AUTHORITY = "precedent, not authority"


@dataclass(frozen=True)
class WhatsminerAvenueRow:
    """One install lane for one control-board generation / source state."""

    lane_id: str
    board: str
    soc: str
    models: str
    source: str
    lane_kind: str
    state: str
    missing: str
    precedent: str
    evidence: tuple[str, ...]
    plan_command: str

    @property
    def state_label(self) -> str:
        return _STATE_LABELS[self.state]

    def to_dict(self) -> dict[str, Any]:
        return {
            "lane_id": self.lane_id,
            "board": self.board,
            "soc": self.soc,
            "models": self.models,
            "source": self.source,
            "lane_kind": self.lane_kind,
            "state": self.state,
            "state_label": self.state_label,
            "missing": self.missing,
            "precedent": self.precedent,
            "evidence": list(self.evidence),
            "plan_command": self.plan_command,
            "device_contact": "none",
            "authorizes_execution": False,
        }


_CB6_BUILD_MISSING = (
    "The DCENT_OS H616 build itself: Phase 0 UART recon (secure-enable "
    "bit + LUKS master key + rootfs/btminer dump), Phase 2 Buildroot "
    "aarch64 rootfs, Phase 3 K-series ASIC driver (KF1978 on the lab "
    "M60S class), then the CHIPSENIMA/IMAGEWTY image builder with "
    "round-trip proof and the signed release ceremony."
)

_ROWS: tuple[WhatsminerAvenueRow, ...] = (
    WhatsminerAvenueRow(
        lane_id="cb6-h616/sd-chipsenima",
        board=BOARD_CB6_H616,
        soc="Allwinner H616 (sun50iw9p1)",
        models="M50/M60/M70 series (CB6 control boards)",
        source="stock",
        lane_kind=LANE_EXTERNAL_MEDIA,
        state=STATE_BUILD_PENDING,
        missing=_CB6_BUILD_MISSING,
        precedent=(
            "MicroBT's own SD program flashes through this exact rail "
            "(CHIPSENIMA_v1.0, fully decoded: 26-entry table, dual p2/"
            "p2_stock variants); the format is fail-safe — a corrupt "
            "image is checksum-rejected and NAND firmware is kept. "
            f"{_PRECEDENT_NOT_AUTHORITY}: the stock rail proves the "
            "mechanism, not DCENT's right to reuse it."
        ),
        evidence=(
            "projects/dcentos-whatsminer/docs/SD_CARD_BUILD_PLAN.md (S3, S14)",
            "projects/dcentos-whatsminer/docs/PARTITION_LAYOUT.md",
            "research/whatsminer/SD_CARD_IMAGE_ANALYSIS.md",
        ),
        plan_command="dcent unpack <stock .bin/.ima> --list",
    ),
    WhatsminerAvenueRow(
        lane_id="cb6-h616/sd-imagewty",
        board=BOARD_CB6_H616,
        soc="Allwinner H616 (sun50iw9p1)",
        models="M50/M60/M70 series (boards made after 2023-12-13)",
        source="stock or incumbent third-party",
        lane_kind=LANE_EXTERNAL_MEDIA,
        state=STATE_BUILD_PENDING,
        missing=_CB6_BUILD_MISSING,
        precedent=(
            "The incumbent third-party ecosystem (ASICDip; vnish.farm "
            "redistributes the identical kit — no native VNish Whatsminer "
            "build exists) flashes a FULL custom firmware with plaintext "
            "rootfs on this exact board class via an Allwinner IMAGEWTY "
            "SD image + PhoenixCard writer: empirical proof the SD rail "
            "accepts third-party content. The toolbox already ships the "
            "host-only IMAGEWTY analyzer (core/whatsminer_asicdip_recovery). "
            f"{_PRECEDENT_NOT_AUTHORITY}: their kit is never copied into "
            "shipping code."
        ),
        evidence=(
            "research/whatsminer/WAVE3_VNISH_WM_1_6_0_1_RE.md",
            "research/asicdip/ASICDIP_M2X_M6X_RE.md",
            "src/dcent_toolbox/core/whatsminer_asicdip_recovery.py",
        ),
        plan_command="dcent whatsminer-avenues",
    ),
    WhatsminerAvenueRow(
        lane_id="cb6-h616/api-update-firmware",
        board=BOARD_CB6_H616,
        soc="Allwinner H616 (sun50iw9p1)",
        models="M50/M60/M70 series",
        source="stock",
        lane_kind=LANE_NETWORK_API,
        state=STATE_CONTAINER_PENDING,
        missing=(
            "A firmware container the stock updater accepts: either the "
            "eFuse/LUKS key extraction (Phase 0; held evidence says the "
            "LUKS key is shared per board variant, not per-SoC — one "
            "extraction serves a variant) so a stock-shaped upgrade .bin "
            "can be produced, or a deliberate DCENT-owned container "
            "acceptance strategy. Plus the DCENT_OS build itself. The "
            "BTMiner V2 (tcp/4028, AES-256-ECB token auth) and V3 "
            "(tcp/4433) protocols — including update_firmware — are "
            "already implemented in the toolbox backends; the LuCI web "
            "upgrade page and WhatsMinerTool push through the same rail."
        ),
        precedent=(
            "MicroBT's own OTA path (Whatsminer-all-*.bin via "
            "update_firmware). The lab M60S class runs with the write "
            "API enabled. "
            f"{_PRECEDENT_NOT_AUTHORITY}."
        ),
        evidence=(
            "projects/dcentos-whatsminer/the project docs (BTMiner API Reference)",
            "src/dcent_toolbox/backends/whatsminer.py",
            "src/dcent_toolbox/backends/whatsminer_v3.py",
            "research/whatsminer/STOCK_2025_H616_RE.md",
        ),
        plan_command="dcent scan --help",
    ),
    WhatsminerAvenueRow(
        lane_id="cb6-h616/uart-console",
        board=BOARD_CB6_H616,
        soc="Allwinner H616 (sun50iw9p1)",
        models="M50/M60/M70 series",
        source="any",
        lane_kind=LANE_SERIAL_CONSOLE,
        state=STATE_PHASE0_PREREQ,
        missing=(
            "The single unblock for the whole CB6 campaign: capture the "
            "boot log (boot0 prints the PMU identity), read the "
            "secure-enable bit, extract the LUKS master key "
            "(dmsetup table --showkeys), dump rootfs + btminer. This is "
            "recon, not a customer install lane."
        ),
        precedent=(
            "Documented Phase 0 of the dcentos-whatsminer 5-phase plan; "
            "UART0 PH0/PH1 115200 mapped from the extracted DTB. "
            f"{_PRECEDENT_NOT_AUTHORITY}."
        ),
        evidence=(
            "projects/dcentos-whatsminer/docs/SD_CARD_BUILD_PLAN.md (Phase 0)",
            "projects/dcentos-whatsminer/the project docs (PMIC identity)",
        ),
        plan_command="dcent whatsminer-avenues",
    ),
    WhatsminerAvenueRow(
        lane_id="cb6-h616/fel-usb",
        board=BOARD_CB6_H616,
        soc="Allwinner H616 (sun50iw9p1)",
        models="M50/M60/M70 series",
        source="any",
        lane_kind=LANE_USB_BOOT,
        state=STATE_UNPROVEN,
        missing=(
            "Whether FEL (Allwinner USB boot) survives the eFuse secure "
            "config on production boards — unknown until the Phase 0 "
            "witness. If available, it is the deterministic recovery "
            "rail (sunxi-fel); if fused off, recovery is SD/NAND-reflash."
        ),
        precedent=(
            "Allwinner BROM FEL is the ecosystem-standard recovery "
            "vector on non-locked boards. "
            f"{_PRECEDENT_NOT_AUTHORITY}."
        ),
        evidence=(
            "projects/dcentos-whatsminer/docs/SD_CARD_BUILD_PLAN.md (S8.4)",
        ),
        plan_command="dcent whatsminer-avenues",
    ),
    WhatsminerAvenueRow(
        lane_id="cb6-h616/ssh",
        board=BOARD_CB6_H616,
        soc="Allwinner H616 (sun50iw9p1)",
        models="M50/M60/M70 series",
        source="stock",
        lane_kind=LANE_NETWORK_API,
        state=STATE_REMOVED,
        missing=(
            "Nothing to build: current stock removed dropbear (older "
            "builds shipped the UID-0 'micro' user). Network staging "
            "must ride the BTMiner API rail instead."
        ),
        precedent=(
            "Held Phase-1 RE: 'SSH removed from newer firmware — need "
            "UART console for shell access'. "
            f"{_PRECEDENT_NOT_AUTHORITY}."
        ),
        evidence=(
            "projects/dcentos-whatsminer/the project docs (Blocked)",
            "research/whatsminer/WHATSMINER_M60S_RE.md",
        ),
        plan_command="dcent whatsminer-avenues",
    ),
    WhatsminerAvenueRow(
        lane_id="cb6-h616/source-asicdip",
        board=BOARD_CB6_H616,
        soc="Allwinner H616 (sun50iw9p1)",
        models="M2x-M6x flashed with the incumbent kit",
        source="incumbent third-party (ASICDip)",
        lane_kind=LANE_SOURCE_DIALECT,
        state=STATE_SOURCE_TYPED,
        missing=(
            "Install-over-ASICDip gates on the same DCENT_OS build, and "
            "is arguably the easiest first network lane: the incumbent's "
            "rootfs is plaintext and the write API stays enabled. "
            "Detection side is already shipped (the IMAGEWTY analyzer "
            "fingerprints their recovery image; the atlas IOC is absent "
            "from these units)."
        ),
        precedent=(
            "The incumbent's units are file-tree-indistinguishable from "
            "stock except the btminer ELF (held RE, byte-verified). "
            f"{_PRECEDENT_NOT_AUTHORITY}."
        ),
        evidence=(
            "research/whatsminer/WAVE3_VNISH_WM_1_6_0_1_RE.md",
            "src/dcent_toolbox/core/whatsminer_asicdip_recovery.py",
        ),
        plan_command="dcent unpack <image> --list",
    ),
    WhatsminerAvenueRow(
        lane_id="cb-h6os/lanes",
        board=BOARD_CB_H6OS,
        soc="Allwinner H6 / H6os (CB4 class)",
        models="M10/M20/M30/M30S era",
        source="stock",
        lane_kind=LANE_EXTERNAL_MEDIA,
        state=STATE_NO_BUILD_TARGET,
        missing=(
            "A DCENT_OS build target decision: containers are decoded "
            "(Gen-1 fe0a798c XOR-0x78 = fully readable; Gen-2a h6os "
            "slot identified) and an external recovery-image reference "
            "exists (the CB4/H6os test-image case study), but DCENT "
            "scopes the firmware port to CB6/H616. Promotion would be a "
            "family-lane copy, not new architecture."
        ),
        precedent=(
            "External CB4 recovery-image project analysed in-corpus "
            "(unlicensed — reference only, never reused). "
            f"{_PRECEDENT_NOT_AUTHORITY}."
        ),
        evidence=(
            "research/whatsminer/STOCK_2019_FE0A_RE.md",
            "research/whatsminer/STOCK_2022_H33_RE.md",
            "projects/dcentos-whatsminer/docs/EXT_REF_SKOT_H6OS_RECOVERY_CROSSREF.md",
        ),
        plan_command="dcent unpack <gen1 .bin> --list",
    ),
    WhatsminerAvenueRow(
        lane_id="bt1000-h3-zynq/lanes",
        board=BOARD_BT1000,
        soc="Allwinner H3 (sun8iw7p1) + a Xilinx Zynq variant",
        models="M3 era (2019 firmware line)",
        source="stock",
        lane_kind=LANE_EXTERNAL_MEDIA,
        state=STATE_NO_BUILD_TARGET,
        missing=(
            "A DCENT_OS build target decision: the 2019 Gen-1 container "
            "is fully readable (XOR-0x78 + gzip(tar); stripped musl "
            "cgminer RE-able with no crypto barrier), but the M3-era "
            "fleet is economically legacy — no DCENT build is planned."
        ),
        precedent=(
            "2019 dual-target stock (H3 + Zynq in one .bin) documented "
            "in-corpus. "
            f"{_PRECEDENT_NOT_AUTHORITY}."
        ),
        evidence=(
            "research/whatsminer/STOCK_2019_FE0A_RE.md",
        ),
        plan_command="dcent unpack <gen1 .bin> --list",
    ),
)

# --- firmware-side ladder (dcentos-whatsminer 5-phase plan) ------------------
FIRMWARE_LADDER: tuple[dict[str, Any], ...] = (
    {
        "phase": 0,
        "name": "UART recon witness",
        "gates": "secure-enable bit, PMU identity, LUKS master key, rootfs dump",
        "status": "pending — the single unblock for every CB6 lane",
    },
    {
        "phase": 1,
        "name": "CHIPSENIMA tooling",
        "gates": "unpack/pack/replace + round-trip verify against the decoded container",
        "status": "spec ready (SD_CARD_BUILD_PLAN.md §12)",
    },
    {
        "phase": 2,
        "name": "Minimal DCENT_OS H616 rootfs",
        "gates": "Buildroot aarch64; UART HAL already real + host-proven, never run on H616 metal",
        "status": "pending",
    },
    {
        "phase": 3,
        "name": "K-series ASIC driver",
        "gates": "KF1978 (lab M60S_VK10 class, chip id 0x1978) fails closed today; KF1950 partial",
        "status": "the true mining blocker",
    },
    {
        "phase": 4,
        "name": "Production SD + OTA",
        "gates": "A/B sysupgrade, keepalive watchdog handover, signed capsule ceremony",
        "status": "planned",
    },
    {
        "phase": 5,
        "name": "Multi-model rollout",
        "gates": "191-model spec CSV already extracted; per-chip driver variants",
        "status": "planned",
    },
)

_CORPUS_SOURCES = (
    "research/whatsminer/ (8 RE reports)",
    "projects/dcentos-whatsminer/ (Phase-1 RE complete, 5-phase build plan)",
    "research/firmware-archive/whatsminer/stock/ (canonical specimens)",
    "BIBLE_2026_05_01_WHATSMINER_CONTAINERS.md (container generations)",
)


def build_whatsminer_install_avenues() -> dict[str, Any]:
    """Full offline avenues envelope for every typed Whatsminer lane."""

    rows = [row.to_dict() for row in _ROWS]

    summary: dict[str, Any] = {}
    for state in sorted({row["state"] for row in rows}):
        state_rows = [row for row in rows if row["state"] == state]
        summary[state] = {
            "label": _STATE_LABELS[state],
            "rows": len(state_rows),
            "lanes": sorted(row["lane_id"] for row in state_rows),
        }

    return {
        "schema_version": WM_SCHEMA_VERSION,
        "kind": "whatsminer_install_avenues",
        "question": (
            "By which lane could DCENT_Toolbox install DCENT_OS on a "
            "MicroBT Whatsminer, and which single named piece is missing?"
        ),
        "device_contact": "none",
        "authorizes_execution": False,
        "plan_only": True,
        "parity_note": (
            "No incumbent ships open-source Whatsminer firmware: Braiins "
            "and Luxor are Bitmain-only, and vnish.farm's Whatsminer "
            "channel is a byte-identical redistribution of the closed "
            "ASICDip kit (no native VNish Whatsminer build exists, "
            "2026-05-02 crawl). DCENT would be the first open-source "
            "entrant on this vendor."
        ),
        "precedent_not_authority": (
            "Every industry precedent named here proves a rail accepts "
            "third-party content; none grants DCENT rights and none of "
            "the incumbent artifacts are copied into shipping code."
        ),
        "rows": rows,
        "summary": summary,
        "dcentos_side_ladder": [dict(step) for step in FIRMWARE_LADDER],
        "evidence_sources": list(_CORPUS_SOURCES),
    }


__all__ = [
    "BOARD_BT1000",
    "BOARD_CB6_H616",
    "BOARD_CB_H6OS",
    "FIRMWARE_LADDER",
    "LANE_EXTERNAL_MEDIA",
    "LANE_NETWORK_API",
    "LANE_SERIAL_CONSOLE",
    "LANE_SOURCE_DIALECT",
    "LANE_USB_BOOT",
    "STATE_BUILD_PENDING",
    "STATE_CONTAINER_PENDING",
    "STATE_NO_BUILD_TARGET",
    "STATE_PHASE0_PREREQ",
    "STATE_REMOVED",
    "STATE_SOURCE_TYPED",
    "STATE_UNPROVEN",
    "WhatsminerAvenueRow",
    "WM_SCHEMA_VERSION",
    "build_whatsminer_install_avenues",
]
