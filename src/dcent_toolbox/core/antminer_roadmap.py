# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Antminer S9-to-S23 preparedness roadmap.

This is intentionally not a flash support matrix. It exposes dormant RE and
catalog data that is useful for planning DCENT_Toolbox/DCENT_OS compatibility
without implying that any in-development model can be flashed today.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AntminerRoadmapRow:
    """Single model-line preparedness row."""

    generation: str
    model_line: str
    representative_models: tuple[str, ...]
    control_board_families: tuple[str, ...]
    board_targets: tuple[str, ...]
    asic_families: tuple[str, ...]
    image_targets: tuple[str, ...]
    toolbox_state: str
    firmware_image_state: str
    flash_policy: str
    blockers: tuple[str, ...]
    next_steps: tuple[str, ...]
    evidence: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "generation": self.generation,
            "model_line": self.model_line,
            "representative_models": list(self.representative_models),
            "control_board_families": list(self.control_board_families),
            "board_targets": list(self.board_targets),
            "asic_families": list(self.asic_families),
            "image_targets": list(self.image_targets),
            "toolbox_state": self.toolbox_state,
            "firmware_image_state": self.firmware_image_state,
            "flash_policy": self.flash_policy,
            "blockers": list(self.blockers),
            "next_steps": list(self.next_steps),
            "evidence": list(self.evidence),
        }


def build_antminer_roadmap() -> tuple[AntminerRoadmapRow, ...]:
    """Return conservative preparedness rows for Antminer SHA-256 lines."""

    return (
        AntminerRoadmapRow(
            generation="s9",
            model_line="S9 / S9i / S9j / T9+ / R4",
            representative_models=("Antminer S9", "Antminer S9i", "Antminer S9j", "Antminer T9+", "Antminer R4"),
            control_board_families=("Xilinx Zynq AM1",),
            board_targets=("am1-s9", "am1-t9", "am1-r4", "am1-s9d"),
            asic_families=("BM1387", "BM1391", "BM1393"),
            image_targets=("s9", "am1-s9"),
            toolbox_state="s9-ready-siblings-cataloged",
            firmware_image_state="s9-route-ready-capstone-gated",
            flash_policy="s9-enabled-siblings-evidence-gap",
            blockers=(
                "S9 is the only AM1 lane with mature DCENT_OS install/SD coverage.",
                "S9i/S9j/T9+/R4/S9D need exact board-target package tests before being promoted from catalog rows.",
            ),
            next_steps=(
                "Split AM1 sibling rows into explicit support facts once package fixtures and board identity probes exist.",
                "Keep existing S9 install and SD paths unchanged while adding read-only catalog coverage.",
            ),
            evidence=(
                "docs/PLATFORMS.md",
                "src/dcent_toolbox/core/flash_readiness.py",
            ),
        ),
        AntminerRoadmapRow(
            generation="s17",
            model_line="S17 / S17 Pro / S17e / S17+ / T17 / T17e / T17+",
            representative_models=(
                "Antminer S17",
                "Antminer S17 Pro",
                "Antminer S17+",
                "Antminer T17",
                "Antminer T17+",
            ),
            control_board_families=("Xilinx Zynq AM2",),
            board_targets=("am2-s17", "am2-s17plus", "am2-t17", "am2-t17plus"),
            asic_families=("BM1397", "BM1397e", "BM1396"),
            image_targets=("dcentos_am2_s17pro_zynq_defconfig", "dcentos-sysupgrade-am2-s17pro.tar"),
            toolbox_state="runtime-route-cataloged",
            firmware_image_state="first-class-runtime-target-rootfs-only-until-kernel-proof",
            flash_policy="runtime-only-evidence-gap",
            blockers=(
                "No live S17/T17 DCENT_OS first-hash or rollback proof is recorded.",
                "The am2-s17p Buildroot/sysupgrade target exists, but it is runtime/rootfs-only until an S17 kernel, rollback, and live unit proof land.",
                "S17+/T17+ are cataloged as BM1396, but the BM1396 production driver remains fail-closed until live enumerate proof.",
            ),
            next_steps=(
                "Keep Toolbox route-facing am2-s17 separate from package board identity am2-s17p with explicit alias tests.",
                "Acquire one S17/T17 bench unit for runtime proof before any persistent route.",
            ),
            evidence=(
                "docs/PLATFORMS.md",
            ),
        ),
        AntminerRoadmapRow(
            generation="s19",
            model_line="S19 / S19 Pro / S19a / S19i / S19 hydro variants",
            representative_models=(
                "Antminer S19",
                "Antminer S19 Pro",
                "Antminer S19a",
                "Antminer S19i",
                "Antminer S19 Hydro",
                "Antminer S19 Pro Hydro",
            ),
            control_board_families=("Xilinx Zynq AM2", "Amlogic A113D / AMLCtrl", "AM335x BeagleBone"),
            board_targets=("am2-s19pro", "plain-s19-unclassified"),
            asic_families=("BM1398",),
            image_targets=("dcentos_am2_s19pro_defconfig", "dcentos-sysupgrade-am2-s19pro.tar"),
            toolbox_state="s19pro-runtime-plain-s19-blocked",
            firmware_image_state="s19pro-buildroot-and-sysupgrade-target-lab-gated",
            flash_policy="runtime-or-lab-only",
            blockers=(
                "Plain S19 has multiple observed control-board families and must not inherit S19 Pro support.",
                "S19 Pro native cold-boot mining is proven, and sibling AM2 executor/rollback evidence exists; the missing gate is S19 Pro-specific persistent NAND flash plus signed package, rollback, and first-boot manageability proof.",
            ),
            next_steps=(
                "Capture exact plain-S19 identity probes and create separate rows for XIL, AML, and BB if confirmed.",
                "Keep S19 Pro AM2 as runtime/lab until a S19 Pro-unit signed persistent flash and rollback closeout lands.",
            ),
            evidence=(
                "docs/PLATFORMS.md",
            ),
        ),
        AntminerRoadmapRow(
            generation="s19j",
            model_line="S19j / S19j Pro / S19j Pro+ / S19j+",
            representative_models=(
                "Antminer S19j",
                "Antminer S19j Pro",
                "Antminer S19j Pro+",
                "Antminer S19j+",
            ),
            control_board_families=(
                "Xilinx Zynq AM2",
                "AM335x BeagleBone",
                "Amlogic A113D / AMLCtrl",
                "Cvitek CV1835",
            ),
            board_targets=("am2-s19jpro-zynq", "am3-bb-s19jpro", "amlogic-s19j", "cv1835-s19jpro"),
            asic_families=("BM1362",),
            image_targets=("am2-s19jpro", "am3-bb-s19jpro"),
            toolbox_state="multi-variant-partial",
            firmware_image_state="xil-bb-build-adjacent-aml-lab-cv-detect-only",
            flash_policy="variant-gated",
            blockers=(
                "XIL native accepted-share proof exists; public promotion still needs immutable artifact publication and witnessed clean-unit capstone evidence.",
                "BB runtime mining is proven but SD presence still causes a reset loop on the live unit.",
                "Stock AMLCtrl is not a normal in-place flash target.",
                "CV1835 has no admitted artifact, runtime, install, update, or recovery lane.",
            ),
            next_steps=(
                "Make control-board classification mandatory before any S19j Pro action.",
                "Close XIL public artifact/live capstone proof, BB serial SD boot logs, and AML restore-verified lab gates; keep CV1835 detection-only until a complete recoverable design is admitted.",
            ),
            evidence=(
                "docs/PLATFORMS.md",
            ),
        ),
        AntminerRoadmapRow(
            generation="s19xp",
            model_line="S19 XP / S19j XP / S19k Pro",
            representative_models=(
                "Antminer S19 XP",
                "Antminer S19 XP Hyd",
                "Antminer S19j XP",
                "Antminer S19j XP Plus",
                "Antminer S19k Pro",
            ),
            control_board_families=("Amlogic A113D / AMLCtrl", "Cvitek CV1835", "Xilinx Zynq AM2", "AM335x BeagleBone"),
            board_targets=("amlogic-s19k", "amlogic-s19xp", "cv1835-s19xp", "xil-s19xp"),
            asic_families=("BM1366",),
            image_targets=("am3-s19kpro",),
            toolbox_state="s19k-runtime-other-xp-cataloged",
            firmware_image_state="s19k-build-target-xp-named-only",
            flash_policy="runtime-or-evidence-gap",
            blockers=(
                "Only S19k Pro AML has a live local lane; S19 XP and S19j XP remain catalog-level.",
                "XP hydro/XIL and CV variants require exact probes before image targets are created.",
            ),
            next_steps=(
                "Promote S19k Pro AML only after cold-boot, restore, and rollback gates close.",
                "Add S19 XP/S19j XP rows as catalog-only until live probe artifacts exist.",
            ),
            evidence=(
                "docs/PLATFORMS.md",
            ),
        ),
        AntminerRoadmapRow(
            generation="s21",
            model_line="S21 / S21+ / S21 Pro / S21 XP / hydro / immersion",
            representative_models=(
                "Antminer S21",
                "Antminer S21+",
                "Antminer S21 Pro",
                "Antminer S21 XP",
                "Antminer S21 Hyd",
                "Antminer S21 XP Hyd",
                "Antminer S21 XP Imm",
            ),
            control_board_families=("Amlogic A113D / AMLCtrl", "Cvitek CV1835", "Xilinx Zynq AM2"),
            board_targets=(
                "amlogic-s21",
                "amlogic-s21pro",
                "amlogic-s21xp",
                "cv1835-s21",
                "xil-s21-hydro",
            ),
            asic_families=("BM1368", "BM1370"),
            image_targets=("am3-s21",),
            toolbox_state="s21-aml-lab-cv-xil-cataloged",
            firmware_image_state="s21-aml-build-target",
            flash_policy="runtime-or-rootfs-window-lab-only",
            blockers=(
                "Production S21 air evidence is AML; AMTC Zynq fixture evidence is not production control-board evidence.",
                "S21 CV and XIL hydro variants need live probes before board targets are exposed.",
                "S21 Pro / S21 XP carry BM1370 (3 nm) not BM1368; their amlogic-s21pro/amlogic-s21xp routes stay runtime-only/evidence-gap until a BM1370 bench unit lands.",
            ),
            next_steps=(
                "Keep S21 AML on runtime/rootfs-window lab gates.",
                "Phase 2B (v2 sweep) split S21 Pro/XP into explicit amlogic-s21pro/amlogic-s21xp board targets so BM1370 units no longer silently route through the BM1368 S21 path.",
                "Do not enable BM1370 flash without live identity, recovery, and mining proof on a S21 Pro/XP bench unit.",
            ),
            evidence=(
                "docs/PLATFORMS.md",
            ),
        ),
        AntminerRoadmapRow(
            generation="t21",
            model_line="T21",
            representative_models=("Antminer T21",),
            control_board_families=("Amlogic A113D / AMLCtrl", "Cvitek CV1835", "Xilinx Zynq AM2"),
            board_targets=("amlogic-t21", "cv1835-t21", "xil-t21"),
            asic_families=("BM1368",),
            image_targets=(),
            toolbox_state="catalog-only",
            firmware_image_state="no-dcent-image-target",
            flash_policy="evidence-gap",
            blockers=(
                "T21 is present in the RE catalog but has no first-class DCENT Toolbox route or Buildroot image target.",
                "Public and corpus data name several control-board families; exact hardware proof is missing locally.",
            ),
            next_steps=(
                "Acquire a T21 unit or firmware fixture set before defining first-class board targets.",
                "Reuse S21-family ASIC/PSU profiles only after hashboard and control-board probes agree.",
            ),
            evidence=("docs/PLATFORMS.md",),
        ),
        AntminerRoadmapRow(
            generation="s23",
            model_line="S23",
            representative_models=("Antminer S23",),
            control_board_families=("Amlogic-class placeholder",),
            board_targets=("future-s23",),
            asic_families=("BM1373 placeholder",),
            image_targets=(),
            toolbox_state="named-only",
            firmware_image_state="pre-hardware-placeholder",
            flash_policy="future-do-not-flash",
            blockers=(
                "S23 is only a placeholder in the local catalog; no live hardware, vendor firmware, board target, or recovery proof exists.",
                "Any S23 support must start from inventory/fingerprint labels, not flash paths.",
            ),
            next_steps=(
                "Track public product releases and acquire stock firmware before adding concrete board families.",
                "Require live probe, boot-chain map, package artifact, and rollback proof before any support promotion.",
            ),
            evidence=("docs/PLATFORMS.md",),
        ),
    )


def build_antminer_roadmap_dict() -> dict[str, object]:
    """Return a machine-readable Antminer preparedness roadmap."""

    rows = build_antminer_roadmap()
    return {
        "schema_version": 1,
        "kind": "antminer_roadmap",
        "scope": "planning_only_not_flash_support",
        "rows": [row.to_dict() for row in rows],
    }
