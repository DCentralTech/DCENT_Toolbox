# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Antminer S9-to-S23 preparedness roadmap.

This is intentionally not a flash support matrix. It exposes dormant RE and
catalog data that is useful for planning DCENT_Toolbox/DCENT_OS compatibility
without implying that any in-development model can be flashed today.
"""

from __future__ import annotations

from dataclasses import dataclass


# Exact S9-S21 marketing identities held by dcentrald-re-catalog. This tuple is
# informational and non-authorizing: tests pin it byte-for-byte to the typed RE
# surface registry, while install availability is derived separately from
# callable Toolbox route facts.
ANTMINER_RE_VARIANTS_S9_TO_S21: tuple[tuple[str, str, str], ...] = (
    ("s9", "Antminer S9", "Exact"), ("s9i", "Antminer S9i", "Exact"),
    ("s9j", "Antminer S9j", "Exact"), ("s9k", "Antminer S9k", "Exact"),
    ("s11", "Antminer S11", "Structural"), ("s15", "Antminer S15", "Scaffold"),
    ("t15", "Antminer T15", "Scaffold"), ("s17", "Antminer S17", "Exact"),
    ("s17pro", "Antminer S17 Pro", "Exact"), ("t17", "Antminer T17", "Exact"),
    ("s17plus", "Antminer S17+", "Structural"),
    ("t17plus", "Antminer T17+", "Structural"),
    ("s17e", "Antminer S17e", "Structural"), ("t17e", "Antminer T17e", "Structural"),
    ("s19", "Antminer S19", "Structural"), ("s19pro", "Antminer S19 Pro", "Exact"),
    ("s19a", "Antminer S19a", "Exact"), ("s19apro", "Antminer S19a Pro", "Exact"),
    ("s19i", "Antminer S19i", "Structural"), ("s19j", "Antminer S19j", "Exact"),
    ("s19jpro", "Antminer S19j Pro", "Exact"),
    ("s19jplus", "Antminer S19j+", "Exact"),
    ("s19xp", "Antminer S19 XP", "Exact"), ("s19jxp", "Antminer S19j XP", "Exact"),
    ("s19kpro", "Antminer S19k Pro", "Exact"), ("s21", "Antminer S21", "Exact"),
    ("s21pro", "Antminer S21 Pro", "Exact"), ("s21xp", "Antminer S21 XP", "Exact"),
)


def build_antminer_variant_discovery() -> tuple[dict[str, object], ...]:
    """Operator-visible identities joined to route state without alias authority."""
    from dcent_toolbox.core.flash_readiness import build_flash_readiness
    from dcent_toolbox.core.route_registry import find_route_by_id

    readiness: dict[str, list[object]] = {}
    for row in build_flash_readiness():
        readiness.setdefault(row.model.casefold(), []).append(row)
    roadmap = build_antminer_roadmap()
    output: list[dict[str, object]] = []
    for slug, model, strength in ANTMINER_RE_VARIANTS_S9_TO_S21:
        observed = readiness.get(model.casefold(), [])
        routes = sorted({rid for row in observed for rid in row.toolbox_routes})
        route_rows = [route for rid in routes if (route := find_route_by_id(rid)) is not None]
        available = [route for route in route_rows if route.install_availability == "available"]
        guarded_media = any(
            row.toolbox_install_class == "Experimental installable with explicit acknowledgement"
            for row in observed
        )
        availability = "available" if available or guarded_media else "unavailable"
        maturity = (
            "supported" if any(route.install_maturity == "supported" for route in available)
            else "experimental" if availability == "available"
            else "not_applicable"
        )
        family_row = next(
            (row for row in roadmap if any(rep.casefold() == model.casefold() for rep in row.representative_models)),
            None,
        )
        next_step = (
            next((step for row in observed for step in row.next_steps), "")
            or (family_row.next_steps[0] if family_row and family_row.next_steps else "Collect exact control-board identity and implement a target-bound artifact/writer before installation.")
        )
        output.append({
            "slug": slug,
            "marketing_model": model,
            "identity_evidence": strength,
            "identity_is_authority": False,
            "install_availability": availability,
            "install_maturity": maturity,
            "board_targets": sorted({row.board_target for row in observed if row.board_target != "unknown"}),
            "routes": routes,
            "next_step": next_step,
        })
    return tuple(output)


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
            representative_models=(
                "Antminer S9",
                "Antminer S9i",
                "Antminer S9j",
                "Antminer T9+",
                "Antminer R4",
            ),
            control_board_families=("Xilinx Zynq AM1",),
            board_targets=(
                "am1-s9",
                "am1-s9i",
                "am1-s9j",
                "am1-s9d",
                "am1-t9plus",
                "am1-t9",
                "am1-r4",
            ),
            asic_families=("BM1387", "BM1391", "BM1393"),
            image_targets=("s9", "am1-s9"),
            toolbox_state="s9-ready-s9i-s9j-experimental-media-siblings-partial",
            firmware_image_state="s9-route-ready-s9i-s9j-experimental-removable-boot",
            flash_policy="s9-supported-s9i-s9j-experimental",
            blockers=(
                "S9 is the only AM1 lane with mature DCENT_OS install/SD coverage.",
                "S9i/S9j have exact hash-pinned artifacts and a guarded Experimental removable-media writer; their selector and cold boot remain unwitnessed. S9D/T9+ remain host-artifact-only.",
                "R4 still lacks an exact removable-media bundle.",
            ),
            next_steps=(
                "Witness the selector position and cold boot independently on S9i/S9j to advance them beyond Experimental; close S9D/T9+ before enabling their raw-card routes.",
                "Acquire an exact R4 bundle without inheriting S9 bytes by model name.",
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
            board_targets=(
                "am2-s17",
                "am2-s17p",
                "am2-s17plus",
                "am2-s17e",
                "am2-t17",
                "am2-t17plus",
                "am2-t17e",
            ),
            asic_families=("BM1397", "BM1397e", "BM1396"),
            image_targets=(
                "dcentos_am2_s17pro_zynq_defconfig",
                "dcentos-sysupgrade-am2-s17pro.tar",
            ),
            toolbox_state="package-only-host-artifact-plus-exact-recovery-analysis",
            firmware_image_state="exact-donor-model-bound-fit-package-only",
            flash_policy="package-only-no-execution-authority",
            blockers=(
                "No live S17/T17 DCENT_OS first-hash or rollback proof is recorded.",
                "The am2-s17p target builds an exact-donor, model-bound FIT package, but its contract explicitly denies runtime, update, and install commands.",
                "Exact S17/T17 vendor capsules are verified, but neither held archive contains BOOT.bin/FSBL/U-Boot, so removable recovery images cannot be materialized.",
                "S17e/T17e retain distinct BM1396 catalog identity while held executables self-report BM1397 wire protocol; transport remains fail-closed.",
            ),
            next_steps=(
                "Use the exact S17/T17 recovery analyzer without substituting a DCENT payload or claiming removable boot.",
                "Acquire one S17/T17 bench unit for runtime, rollback, and mining proof before adding any execution route.",
            ),
            evidence=("docs/PLATFORMS.md",),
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
            control_board_families=(
                "Xilinx Zynq AM2",
                "Amlogic A113D / AMLCtrl",
                "AM335x BeagleBone",
            ),
            board_targets=("am2-s19", "am2-s19pro", "plain-s19-unclassified"),
            asic_families=("BM1398",),
            image_targets=("dcentos_am2_s19pro_defconfig", "dcentos-sysupgrade-am2-s19pro.tar"),
            toolbox_state="s19pro-runtime-exact-vendor-recovery",
            firmware_image_state="s19pro-buildroot-and-sysupgrade-target-lab-gated",
            flash_policy="runtime-or-lab-only",
            blockers=(
                "Plain S19 has multiple observed control-board families and must not inherit S19 Pro support.",
                "S19 Pro native cold-boot mining is proven, and sibling AM2 executor/rollback evidence exists; the missing gate is S19 Pro-specific persistent NAND flash plus signed package, rollback, and first-boot manageability proof.",
                "Exact S19/S19 Pro vendor recovery media can be verified locally, but it is a target-unique vendor NAND installer, not a DCENT_OS install path.",
            ),
            next_steps=(
                "Use controller-first identity and the exact Xilinx recovery analyzer; keep plain-S19 XIL, AML, and BB routes separate.",
                "Keep S19 Pro AM2 as runtime/lab until a S19 Pro-unit signed persistent flash and rollback closeout lands.",
            ),
            evidence=("docs/PLATFORMS.md",),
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
            board_targets=(
                "am2-xil-s19j",
                "am2-s19jpro-zynq",
                "am3-bb-s19jpro",
                "amlogic-s19j",
                "cv1835-s19jpro",
            ),
            asic_families=("BM1362",),
            image_targets=("am2-s19jpro", "am3-bb-s19jpro"),
            toolbox_state="multi-variant-partial-with-exact-xil-recovery",
            firmware_image_state="xil-bb-build-adjacent-aml-lab-cv-detect-only",
            flash_policy="variant-gated",
            blockers=(
                "XIL native accepted-share proof exists; public promotion still needs immutable artifact publication and witnessed clean-unit capstone evidence.",
                "Exact S19j/S19j Pro vendor recovery media is locally verifiable/materializable, but does not authorize DCENT payload substitution.",
                "BB runtime mining is proven but SD presence still causes a reset loop on the live unit.",
                "Stock AMLCtrl is not a normal in-place flash target.",
                "CV1835 has a host-prepared candidate and exact one-shot vendor-overlay reinjection workflow, but no local boot hook, DCENT runtime start, or persistent OS install claim.",
            ),
            next_steps=(
                "Make control-board classification mandatory before any S19j Pro action.",
                "Close XIL public artifact/live capstone proof, BB serial SD boot logs, and AML restore-verified lab gates; qualify CV1835 runtime separately before any install claim.",
            ),
            evidence=("docs/PLATFORMS.md",),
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
            control_board_families=(
                "Amlogic A113D / AMLCtrl",
                "Cvitek CV1835",
                "Xilinx Zynq AM2",
                "AM335x BeagleBone",
            ),
            board_targets=(
                "amlogic-s19k",
                "amlogic-s19xp",
                "cv1835-s19xp",
                "am2-xil-s19xp",
            ),
            asic_families=("BM1366",),
            image_targets=("am3-s19kpro", "am3-s19xp"),
            toolbox_state="s19k-and-exact-s19xp-aml-package-xil-recovery",
            firmware_image_state="s19k-guarded-and-x19xp-package-only-amlogic-artifacts",
            flash_policy="s19k-exact-identity-lab; x19xp-amlogic-denied; vendor-recovery-only-where-proved",
            blockers=(
                "S19 XP/S19j XP AML have exact BM1366/A113D package-format artifacts and offline evidence planners, but persistent writes are policy-denied because PCB, PIC/PSU lifecycle, geometry, rollback, and recovery authority remain unresolved.",
                "S19 XP Xilinx has exact vendor recovery media only; S19j XP and CV/BB variants still lack complete target-bound install evidence.",
            ),
            next_steps=(
                "Use the exact Amlogic evidence assessment without granting execution authority or constructing a write transaction.",
                "Acquire S19j XP and exact CV/BB identity/runtime evidence; do not inherit S19 XP bytes across controllers.",
            ),
            evidence=("docs/PLATFORMS.md",),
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
                "s21-hydro-xil",
            ),
            asic_families=("BM1368", "BM1370"),
            image_targets=("am3-s21",),
            toolbox_state="s21-aml-packages-xil-hydro-recovery-cv-gap",
            firmware_image_state="s21-aml-build-target",
            flash_policy="runtime-or-rootfs-window-lab-only",
            blockers=(
                "Production S21 air evidence is AML; AMTC Zynq fixture evidence is not production control-board evidence.",
                "S21 CV needs a live probe and recoverable runtime design; S21 Hydro Xilinx has exact vendor recovery media but no DCENT install authority.",
                "S21 Pro / S21 XP carry BM1370 (3 nm) not BM1368; S21 Pro stays experimental while S21 XP is package-only/evidence-gap pending its exact chain and PIC runtime.",
            ),
            next_steps=(
                "Keep S21/S21 Pro on exact identity/rootfs-window lab gates and S21 XP on its package-only evidence boundary.",
                "Phase 2B (v2 sweep) split S21 Pro/XP into explicit amlogic-s21pro/amlogic-s21xp board targets so BM1370 units no longer silently route through the BM1368 S21 path.",
                "Do not enable BM1370 flash without exact-target live identity, recovery, and mining proof.",
            ),
            evidence=("docs/PLATFORMS.md",),
        ),
        AntminerRoadmapRow(
            generation="t21",
            model_line="T21",
            representative_models=("Antminer T21",),
            control_board_families=("Amlogic A113D / AMLCtrl", "Cvitek CV1835", "Xilinx Zynq AM2"),
            board_targets=("amlogic-t21", "cv1835-t21", "t21-xil"),
            asic_families=("BM1368",),
            image_targets=("am3-t21",),
            toolbox_state="controller-detection-package-recipe-and-xilinx-vendor-recovery",
            firmware_image_state="noninstallable-amlogic-package-recipe",
            flash_policy="no-amlogic-write-authority-or-dcent-install-route",
            blockers=(
                "T21 Amlogic has a non-installable package recipe only; its storage geometry, boot selection, rollback, and stock-revert transaction are unproven.",
                "T21 Xilinx has exact vendor recovery media, but that grants no DCENT_OS install authority.",
                "The CV1835 variant still lacks an admitted DCENT image/install path and exact hardware proof is required per unit.",
            ),
            next_steps=(
                "Use the controller-first selector to separate AML, CV1835, and Xilinx before any operation.",
                "Recover the exact AML storage/boot/recovery transaction before implementing any writer; do not infer the S21 rootfs window.",
                "Witness Xilinx recovery boot/rollback on target hardware before promoting vendor media beyond recovery evidence.",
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
            toolbox_state="offline-stock-analysis",
            firmware_image_state="held-stock-artifacts-analysis-only",
            flash_policy="future-do-not-flash",
            blockers=(
                "Official S23 Hyd. and U3S23H stock artifacts are held for offline analysis; no DCENT_OS image, admitted board identity, or proven recovery transaction is available for this S23 route.",
                "Model recognition and stock-firmware management do not establish replacement-OS installation support.",
            ),
            next_steps=(
                "Inspect held stock firmware with dcent extract-bmu <stock.bmu> --output-dir <new-dir> --json, then dcent describe-amlsecu-boot <new-dir>/datafile.bin --json; --extract-regions <another-new-dir> exports unchanged research spans.",
                "Bind exact controller identity, boot/storage behavior, a DCENT_OS artifact and recovery/rollback proof before promoting an S23 install route.",
            ),
            evidence=(
                "docs/PLATFORMS.md",
                "internal development notes",
                "internal development notes",
            ),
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
        "variants": list(build_antminer_variant_discovery()),
        "identity_note": "Marketing identity is informational and never authorizes a board target, artifact, or writer.",
    }
