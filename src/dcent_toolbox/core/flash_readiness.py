# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Operator-facing DCENT_OS flash readiness summary.

This module deliberately sits above the raw install support facts. The support
matrix answers "which planner routes exist"; this readiness view answers the
bench question operators keep asking: "can I flash this miner with
DCENT_Toolbox, with an SD card image, both, or neither?"
"""

from __future__ import annotations

from dataclasses import dataclass

from dcent_toolbox.core.installer import iter_install_support_facts

# F-7 (Sweep-v3 PR-084): canonical sdcard_state vocabulary.
#
# `structural-na` means "an SD-card install rail will NEVER exist for
# this control board" — it is a structural impossibility, NOT a
# not-yet-done / unproven gap. Mirrors
# `core.vnish_sd_builder.SdBootClass.REFUSED_STRUCTURAL` (the
# code-enforced builder side) and the two memory rules
# (Amlogic
# BootROM SDC-burn is AES-signed by per-SoC OTP) and
# (Cvitek BootROM
# is eMMC-first by design). Previously these cells were labeled
# `not-supported-stock-amlctrl` / `not-implemented` / `unproven`, which
# read like "could be done but isn't" and trained operators to expect a
# future SD path that cannot exist. Distinct from `not-implemented`
# (a real, code-closable-in-principle gap, e.g. BCB100 / am2 S21 Hydro).
SDCARD_STATE_STRUCTURAL_NA = "structural-na"


@dataclass(frozen=True)
class FlashReadinessRow:
    """Read-only flash preparedness row for a miner/control-board lane."""

    model: str
    control_board: str
    board_family: str
    board_target: str
    toolbox_state: str
    toolbox_routes: tuple[str, ...]
    sdcard_state: str
    sdcard_commands: tuple[str, ...]
    artifacts: tuple[str, ...]
    blockers: tuple[str, ...]
    next_steps: tuple[str, ...]
    verdict: str
    public_install_state: str = ""
    # Install-path release vocabulary (2026-07-09). Optional; empty means
    # derive from toolbox/sdcard fields for older rows.
    install_path_class: str = ""
    sd_boot_class: str = ""
    toolbox_install_class: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "model": self.model,
            "control_board": self.control_board,
            "board_family": self.board_family,
            "board_target": self.board_target,
            "toolbox_state": self.toolbox_state,
            "toolbox_routes": list(self.toolbox_routes),
            "sdcard_state": self.sdcard_state,
            "sdcard_commands": list(self.sdcard_commands),
            "artifacts": list(self.artifacts),
            "blockers": list(self.blockers),
            "next_steps": list(self.next_steps),
            "verdict": self.verdict,
            "public_install_state": self.public_install_state or self.verdict,
            "install_path_class": self.install_path_class,
            "sd_boot_class": self.sd_boot_class,
            "toolbox_install_class": self.toolbox_install_class,
        }


def _routes(*route_ids: str) -> tuple[str, ...]:
    available = {fact.route_id for fact in iter_install_support_facts()}
    missing = tuple(route_id for route_id in route_ids if route_id not in available)
    if missing:
        missing_text = ", ".join(missing)
        raise RuntimeError(f"Flash readiness references unregistered route(s): {missing_text}")
    return tuple(route_ids)


def _esp_readiness_row(model: str, asic: str, board_target: str, proof: str) -> FlashReadinessRow:
    route_id = f"dcentos-esp-{board_target}-ota-usb"
    return FlashReadinessRow(
        model=model,
        control_board=f"ESP32-S3 / {asic}",
        board_family="esp32-s3",
        board_target=board_target,
        toolbox_state="ota-usb-supported",
        toolbox_routes=_routes(route_id),
        sdcard_state="not-applicable",
        sdcard_commands=(),
        artifacts=(
            f"dcentaxe-{board_target}-<version>-update.bin",
            f"dcentaxe-{board_target}-<version>-factory.bin",
            f"dcentaxe-{board_target}-<version>-manifest.json",
        ),
        blockers=(
            "OTA/USB package proof requires the companion signed manifest and DCENT_OTA_PUBLIC_KEY_HEX.",
            "Upload/image-write acceptance is not boot, rollback, thermal, or mining proof.",
            "LoRa mesh is scaffolded/default-OFF and is not part of the shipping binary route.",
        ),
        next_steps=(
            "Use dcent install <ip> -f <board>-update.bin for a running AxeOS/DCENT_axe device.",
            "Use dcent flash --serial <port> -f <board>-factory.bin for first USB serial flash.",
            proof,
        ),
        verdict="upload-supported-boot-pending",
    )


def build_flash_readiness() -> tuple[FlashReadinessRow, ...]:
    """Return the current flash readiness rows for active DCENT_OS lanes.

    The order is intentional: mature S9 first, then requested ESP targets,
    then Antminer lanes by generation/control board. Rows are conservative and
    should not be promoted unless the corresponding support facts, SD tooling,
    and live evidence agree.
    """

    return (
        FlashReadinessRow(
            model="Antminer S9",
            control_board="Xilinx Zynq AM1",
            board_family="am1",
            board_target="am1-s9",
            toolbox_state="route-ready-capstone-gated",
            toolbox_routes=_routes(
                "braiinsos-am1-s9-ubi_replace",
                "braiinsos-am1-s9-inactive_slot_repartition",
                "stock-am1-s9-stock_phase1",
                "vnish-am1-s9-ubi_replace",
                "vnish-am1-s9-stock_phase1",
            ),
            sdcard_state="supported",
            sdcard_commands=(
                "dcentos/scripts/build_sd_image.sh --standalone --disk-image",
                "dcentos/scripts/write_sd_card.sh",
                "dcentos/scripts/sd_nand_install.sh",
            ),
            artifacts=("dcentos/output/beta-xil-20260617/DCENTOS_XIL1_S9_beta20260617.tar",),
            blockers=(
                "Public production release still requires immutable HTTPS artifact publication.",
                "Witnessed clean-unit live-install capstone evidence is still required.",
            ),
            next_steps=(
                "Use dcent install with the S9 sysupgrade tar for Toolbox flashing.",
                "Use the S9 SD builder/writer for removable boot (keep card); sd_nand_install.sh is lab NAND-from-SD only.",
            ),
            verdict="route-ready-capstone-gated",
            public_install_state="route-ready-public-artifact-live-capstone-gated",
            install_path_class="Public Beta Supported (SD-try + artifact); NAND live capstone open",
            sd_boot_class="Public Beta Supported (boot-only; keep card)",
            toolbox_install_class="Public Beta Supported (operator-gated live capstone)",
        ),
        _esp_readiness_row(
            "Bitaxe Max",
            "BM1397",
            "bitaxe-max",
            "Driver proven and host-tested; DCENT_axe first-article hardware bring-up is still pending.",
        ),
        _esp_readiness_row(
            "Bitaxe Ultra",
            "BM1366",
            "bitaxe-ultra",
            "Driver proven and host-tested.",
        ),
        _esp_readiness_row(
            "Bitaxe Supra",
            "BM1368",
            "bitaxe-supra",
            "Driver proven and host-tested.",
        ),
        _esp_readiness_row(
            "Bitaxe Gamma",
            "BM1370",
            "bitaxe-gamma",
            "Driver proven and host-tested; Gamma live-verified. Legacy BM1370 lab evidence remains internal context, not a public install target.",
        ),
        _esp_readiness_row(
            "Bitaxe Hex Ultra",
            "6x BM1366",
            "bitaxe-hex-ultra",
            "Hex dispatcher path host-tested; live soak pending.",
        ),
        _esp_readiness_row(
            "Bitaxe Hex Supra",
            "6x BM1368",
            "bitaxe-hex-supra",
            "Hex dispatcher path proven, including the BM1368 job-id fix to 3.7 TH/s documented throughput.",
        ),
        FlashReadinessRow(
            model="Antminer S17 / S17 Pro",
            control_board="Xilinx Zynq AM2",
            board_family="am2",
            board_target="am2-s17",
            toolbox_state="runtime-evidence-gap",
            toolbox_routes=_routes(
                "braiinsos-am2-s17-runtime",
                "stock-am2-s17-evidence-gap",
            ),
            sdcard_state="not-implemented",
            sdcard_commands=(),
            artifacts=(),
            blockers=(
                "BraiinsOS-source S17 has a runtime-only route; stock S17 is a named evidence-gap route.",
                "No live S17 unit has proven persistent DCENT_OS flash, SD boot, or restore-to-stock.",
                "No signed or retained S17 artifact exists; do not point users at a planned tar name until it is built and signed.",
            ),
            next_steps=(
                "Use runtime validation only when SSH access and a local runtime binary are available.",
                "Acquire a BM1397 S17/S17 Pro bench unit and capture UIO, I2C, dsPIC, /proc/mtd, cold-boot, and rollback evidence before promoting any write path.",
            ),
            verdict="runtime-evidence-gap",
        ),
        FlashReadinessRow(
            model="Antminer S19",
            control_board="Xilinx Zynq AM2 (base S19 evidence gap)",
            board_family="am2",
            board_target="am2-s19",
            toolbox_state="evidence-gap",
            toolbox_routes=_routes("stock-am2-s19-evidence-gap"),
            sdcard_state="not-implemented",
            sdcard_commands=(),
            artifacts=(),
            blockers=(
                "Plain S19 has a named AM2 evidence-gap route, but no dedicated base-S19 bench unit has proven cold boot, mining, rollback, or persistent flash.",
                "Firmware corpus evidence also names AML and BB S19 bins, so Plain S19 must not be inferred from S19 Pro or S19j Pro support.",
            ),
            next_steps=(
                "Capture exact model, SoC, HWID, /proc/mtd, board files, cold boot, accepted shares, and rollback evidence.",
                "Keep the route non-writing until the base-S19 bench evidence promotes stock-am2-s19-evidence-gap.",
            ),
            verdict="evidence-gap",
        ),
        FlashReadinessRow(
            model="Antminer S19 Pro",
            control_board="Xilinx Zynq AM2",
            board_family="am2",
            board_target="am2-s19pro",
            toolbox_state="runtime-lab-only",
            toolbox_routes=_routes(
                "braiinsos-am2-s19pro-runtime",
                "braiinsos-am2-s19pro-zynq-persistent-lab",
                "dcentos-am2-s19pro-zynq-persistent-lab",
            ),
            sdcard_state="lab-only",
            sdcard_commands=("dcent sdcard am2-build",),
            artifacts=("dcentos/output/dcentos-s19pro-sd.img",),
            blockers=(
                # 2026-05-19 reconciliation: the am2 persistent executor +
                # restore-verified rollback ARE live-proven on the am2
                # platform (lab unit round-trip 2026-05-16, memory rule
                # reference_am2_persistent_lab_executor_shipped). What is
                # genuinely pending here is the S19 Pro-SPECIFIC persistent
                # flash (only native cold-boot MINING is proven on lab unit,
                # 2026-04-10) plus the shared operator-signing gate.
                "S19 Pro-specific persistent NAND flash not yet performed "
                "(native cold-boot mining IS proven on lab unit, 2026-04-10; "
                "the am2 persistent executor + restore-verified rollback "
                "are proven on the sibling lab unit XIL lane).",
                "Operator-Ed25519-signed package gate (shared with "
                "am2-s19jpro-zynq) — unsigned persistent flash refused.",
                "The S19 Pro SD image is a lab boot artifact, not a NAND installer.",
            ),
            next_steps=(
                "Use runtime-only DCENT_Toolbox deploys for live mining validation.",
                "Persistent path is the am2 persistent-lab route (proven on "
                "lab unit); a S19 Pro-unit run + operator-signed package "
                "promotes this lane (Phase 2).",
                "Use AM2 SD drill only as a removable-media lab exercise with rollback evidence.",
            ),
            verdict="runtime-lab-only",
        ),
        FlashReadinessRow(
            model="Antminer S19j Pro",
            control_board="Xilinx Zynq AM2",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            # 2026-05-19 truth-reconciliation (Phase 0): the prior
            # "runtime-only / blocked / no accepted shares" state was
            # STALE and factually false. Corrected to the proven
            # ground truth with cited evidence; the genuine remaining
            # gates (operator key custody + general-operator
            # manageability) are stated honestly.
            toolbox_state="persistent-lab-gated",
            toolbox_routes=_routes(
                "braiinsos-am2-s19jpro-zynq-runtime",
                "braiinsos-am2-s19jpro-zynq-persistent-lab",
                "dcentos-am2-s19jpro-zynq-runtime",
                "dcentos-am2-s19jpro-zynq-persistent-lab",
            ),
            # Host-complete signed SD bundle exists under releases/am2-sd/… but
            # witnessed cold-boot is still open → Experimental, not Supported.
            sdcard_state="complete-signed-boot-unproven",
            sdcard_commands=(
                "bash dcentos/scripts/stage_am2_sd_artifacts.sh --artifacts-dir <boot-feed>",
                "bash dcentos/scripts/build_am2_s19jpro_sd_disk_image.sh --payload-tar <XIL3.tar> --artifacts <dir>",
                "bash dcentos/scripts/package_am2_sd_release.sh --image <complete.img> --label <slug> --require-complete",
                "releases/am2-sd/am2-s19jpro-sd-recovery-lab-complete/ (host-built complete+signed)",
            ),
            artifacts=(
                "dcentos/output/beta-xil-20260617/DCENTOS_XIL3_S19jPro_beta20260617.tar",
                "dcentos/releases/am2-sd/am2-s19jpro-sd-recovery-lab-complete/dcentos-am2-s19jpro-sd-recovery-lab-complete.img",
            ),
            blockers=(
                "Signed sysupgrade tar exists locally (XIL3 beta20260617); "
                "unsigned packages are still refused for persistent write.",
                "Live Toolbox install requires a CLEAN unit: full-NAND "
                "readback_verified + restore_action_proof.verified=true before "
                "TARGET_SYSUPGRADE. Home unit lab unit (EEPROM 0x51 / dsPIC 0x22) is "
                "NOT public install GO evidence.",
                "AM2 SD: host complete+signed image packaged (CE-410 complete "
                "manifest true), but witnessed cold-boot on clean hardware is "
                "still open — class is Experimental (boot/recovery), not "
                "Supported. SD is not a NAND installer.",
                "Public HTTPS publication + dual-target witnessed capstone still open.",
            ),
            next_steps=(
                "PROVEN host-side: mining lab evidence; signed XIL3 offline; "
                "restore-verified ladder; CE-026 offline nandsim; complete "
                "signed AM2 SD bundle under releases/am2-sd/…",
                "Operator: formal KEY-CEREMONY closeout; AM2 SD cold-boot "
                "witness; live Toolbox install on clean unit per "
                "internal development notes "
                "HTTPS publish + dual capstone.",
            ),
            verdict="lab-gated",
            public_install_state="artifact-supported-live-gated-sd-experimental",
            install_path_class="Artifact Supported; live Blocked (clean unit); SD Public Beta Experimental (complete+signed, boot unproven)",
            sd_boot_class="Public Beta Experimental (complete signed host image; cold-boot unproven)",
            toolbox_install_class="Guarded lab / live Blocked until clean unit + restore_action + capstone",
        ),
        FlashReadinessRow(
            model="Antminer S19j Pro",
            control_board="AM335x BeagleBone BB",
            board_family="am3-bb",
            board_target="am3-bb-s19jpro",
            toolbox_state="sd-first-evidence-gap",
            toolbox_routes=_routes(
                "stock-am3-bb-sd_first_boot",
                "luxos-am3-bb-uninstall-then-stock-sd_first_boot",
            ),
            sdcard_state="under-investigation",
            sdcard_commands=(
                "dcent sdcard am3-bb-validate dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar",
                "dcent sdcard am3-bb-stage dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar --output-dir <stage-dir>",
                # W24-SD-1 (2026-05-22): the PROVEN AM3-BB SD boot path is the
                # VNish boot.bin + `go 0x88000000` flow. The old resident-U-Boot
                # builder boot-looped lab unit and now refuses by default.
                "bash dcentos/scripts/build_am3_bb_sd_vnish_bootbin_image.sh --payload-tar dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar --artifacts <artifact-dir>",
            ),
            artifacts=(
                "dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar",
                # PROVEN VNish-bootbin SD image (build_am3_bb_sd_vnish_bootbin_image.sh).
                # NOT the resident-uboot.img — that chain boot-looped lab unit (W24-SD-1).
                "dcentos/buildroot/output/images/sd_card_am3_bb_s19jpro/dcentos-am3-bb-s19jpro-vnish-bootbin.img",
            ),
            blockers=(
                "Native AM3-BB mining is proven at runtime, but SD cold boot is still boot-looping.",
                "NAND install remains blocked until SD recovery, full NAND backup, and restore-to-stock are proven.",
            ),
            next_steps=(
                "Finish SD boot-loop debug with serial boot logs and exact live kernel/FDT evidence.",
                "After SD boots, prove SSH, MCP/dashboard, and accepted shares from cold S82dcentrald before any NAND plan.",
            ),
            verdict="sd-boot-blocked",
        ),
        FlashReadinessRow(
            model="Antminer S19j Pro",
            control_board="Amlogic A113D / AMLCtrl",
            board_family="amlogic",
            board_target="amlogic-s19j",
            toolbox_state="rootfs-window-lab-only",
            toolbox_routes=_routes(
                "amlogic-s19jpro-stock-rootfs_window_lab",
                # Phase v2-2A (2026-05-15): W15.D VNish-on-Amlogic
                # rootfs-window route (registered in this phase).
                "amlogic-vnish-rootfs_window_lab",
                "vnish-amlogic-s19j-evidence-gap",
                "vnish-amlogic-stock-evidence-gap",
            ),
            sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
            sdcard_commands=(),
            artifacts=(),
            blockers=(
                "STRUCTURAL: Amlogic BootROM SDC-burn is AES-signed by per-SoC OTP — an SD-card install rail is impossible for this control board, not merely unimplemented.",
                "Stock AMLCtrl secure/encrypted boot is not a normal in-place DCENT_OS flash path.",
                "Amlogic S19j Pro work requires root SSH, exact restore-verified backup, package-family match, and physical recovery plan.",
            ),
            next_steps=(
                "Use only runtime or guarded rootfs-window lab work until restore-verified evidence exists for the exact unit.",
                "Prefer board replacement as the salvage route when stock AMLCtrl cannot be safely restored.",
            ),
            verdict="lab-only",
        ),
        FlashReadinessRow(
            model="Antminer S19j Pro",
            control_board="Cvitek CV1835",
            board_family="cv1835",
            board_target="cv1835-s19jpro",
            toolbox_state="emmc-lab-evidence-gap",
            toolbox_routes=_routes("cv1835-s19jpro-emmc-lab"),
            sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
            sdcard_commands=(),
            artifacts=("dcentos/output/dcentos-sysupgrade-cv1835-s19jpro.tar",),
            blockers=(
                "STRUCTURAL: Cvitek CV1835 BootROM is eMMC-first by design — no SD-card install rail exists or can exist. eMMC/runtime recovery is the only path; this is distinct from the (separate) bench-unit gap below.",
                "DCENT has a cv1835-s19jpro build target and route fact, but no live bench unit has proven eMMC recovery.",
                "CV1835 routes remain behind DCENT_CV1835_EMMC_PROVEN=1 until SD/eMMC rollback is proven.",
            ),
            next_steps=(
                "Acquire a CV1835 S19j Pro unit, capture eMMC map and boot logs, and prove readback plus restore.",
                "Keep SD-card and persistent flash automation disabled until recovery proof exists.",
            ),
            verdict="blocked",
        ),
        FlashReadinessRow(
            model="Antminer S19k Pro",
            control_board="Amlogic A113D / AMLCtrl",
            board_family="amlogic",
            board_target="amlogic-s19k",
            toolbox_state="runtime-or-rootfs-window-lab",
            toolbox_routes=_routes(
                "braiinsos-amlogic-s19k-runtime",
                "stock-amlogic-stock-rootfs_window_lab",
            ),
            sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
            sdcard_commands=(),
            artifacts=("dcentos/output/dcentos-sysupgrade-am3-s19kpro.tar",),
            blockers=(
                "STRUCTURAL: Amlogic BootROM SDC-burn is AES-signed by per-SoC OTP — no SD-card install rail can exist for AMLCtrl.",
                "The live S19k Pro lane is AML/BM1366 and first persistent flash is still lab-gated.",
                "No supported DCENT_OS SD-card image path exists for stock AMLCtrl S19k Pro.",
            ),
            next_steps=(
                "Use runtime-only validation first; keep rootfs-window work behind exact backup and restore checks.",
                "Do not promote the am3-s19kpro artifact to persistent flash without cold-boot and rollback proof.",
            ),
            verdict="lab-only",
        ),
        FlashReadinessRow(
            model="Antminer S19k Pro",
            control_board="Cvitek CV1835",
            board_family="cv1835",
            board_target="cv1835-s19kpro",
            toolbox_state="emmc-lab-evidence-gap",
            toolbox_routes=_routes("cv1835-s19kpro-emmc-lab"),
            sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
            sdcard_commands=(),
            artifacts=(),
            blockers=(
                "STRUCTURAL: Cvitek CV1835 BootROM is eMMC-first by design - no SD-card install rail exists or can exist.",
                "A named CV1835 S19k Pro eMMC lab route exists, but there is no cloned Buildroot variant or live CV1835 bench recovery proof for this SKU.",
                "Route remains behind DCENT_CV1835_EMMC_PROVEN=1 and --accept-cv1835-emmc-lab.",
            ),
            next_steps=(
                "Bench-validate cv1835-s19jpro first, then clone the SKU overlay and prove eMMC readback/restore on a S19k Pro CV unit.",
                "Keep all write paths disabled until factory_kernel.bin recovery and repeated sysupgrade round trips are proven.",
            ),
            verdict="blocked",
        ),
        FlashReadinessRow(
            model="Antminer S21",
            control_board="Amlogic A113D",
            board_family="amlogic",
            board_target="amlogic-s21",
            toolbox_state="runtime-or-rootfs-window-lab",
            toolbox_routes=_routes(
                "braiinsos-amlogic-s21-runtime",
                "stock-amlogic-stock-rootfs_window_lab",
                "vnish-amlogic-s21-evidence-gap",
            ),
            sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
            sdcard_commands=(),
            artifacts=(
                "dcentos/output/dcentos-sysupgrade-am3-s21.tar",
                "dcentos/output/dcentos-amlogic-s21.bin",
            ),
            blockers=(
                "STRUCTURAL: Amlogic BootROM SDC-burn is AES-signed by per-SoC OTP — an SD-card install rail can never exist.",
                "S21 is Amlogic, not Xilinx; the current path is runtime or guarded rootfs-window lab, not SD boot.",
                "Rootfs-window lab requires root SSH, exact restore-verified backup, readback verification, and physical recovery plan.",
            ),
            next_steps=(
                "Use runtime-only deploys for BraiinsOS S21 validation.",
                "Use stock rootfs-window lab only after restore-verified artifacts exist for the exact miner.",
            ),
            verdict="lab-only",
        ),
        FlashReadinessRow(
            model="Antminer S21",
            control_board="Cvitek CV1835",
            board_family="cv1835",
            board_target="cv1835-s21",
            toolbox_state="emmc-lab-evidence-gap",
            toolbox_routes=_routes("cv1835-s21-emmc-lab"),
            sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
            sdcard_commands=(),
            artifacts=(),
            blockers=(
                "STRUCTURAL: Cvitek CV1835 BootROM is eMMC-first by design — no SD-card install rail exists or can exist. The no-bench-unit gap below is separate.",
                "Public matrices name CVITEK S21 air variants and a named eMMC lab route exists, but DCENT has no live S21 CV unit or cloned Buildroot variant.",
                "CV1835 eMMC recovery must be proven before any write path is exposed.",
            ),
            next_steps=(
                "Capture a live S21 CV probe and eMMC/boot recovery evidence.",
                "Clone the SKU overlay only after cv1835-s19jpro is bench-validated; keep cv1835-s21-emmc-lab blocked until recovery proof exists.",
            ),
            verdict="blocked",
        ),
        FlashReadinessRow(
            model="Antminer S21 Hydro",
            control_board="Xilinx Zynq AM2",
            board_family="am2",
            board_target="unknown",
            toolbox_state="not-targeted",
            toolbox_routes=(),
            sdcard_state="not-implemented",
            sdcard_commands=(),
            artifacts=(),
            blockers=(
                "Public support matrices name Xilinx S21 Hydro variants, but the local production S21 evidence is Amlogic air.",
                "The AMTC Zynq S21 fixture is a hashboard test fixture and must not be copied as a production S21 Hydro image recipe.",
            ),
            next_steps=(
                "Capture a live S21 Hydro Xilinx control board before defining a board_target.",
                "Keep S21 Hydro out of AM2 SD and persistent-flash commands until exact hardware proof exists.",
            ),
            verdict="blocked",
        ),
        # F-7 (Sweep-v3 PR-084): BCB100 was omitted from the readiness
        # matrix entirely. It is the refuse-by-default STM32MP15 lab
        # scaffold (Braiins replacement control board). Note: SD here is
        # NOT structural-na — STM32MP15 can technically SD-boot — it is a
        # genuine not-implemented gap (no builder, no bench unit), which
        # is exactly why it must be a DISTINCT state from the Amlogic /
        # CV1835 structural-na cells above.
        FlashReadinessRow(
            model="Antminer S19 family (BCB100 control board)",
            control_board="Braiins BCB100 / STM32MP157",
            board_family="bcb100",
            board_target="bcb100-s19jpro",
            toolbox_state="passthrough-lab-evidence-gap",
            toolbox_routes=_routes("bcb100-s19jpro-passthrough-lab"),
            sdcard_state="not-implemented",
            sdcard_commands=(),
            artifacts=(
                "dcentos/configs/bcb100-s19jpro-passthrough-lab.toml",
            ),
            blockers=(
                "BCB100 is a refuse-by-default lab scaffold: the HAL constructor refuses unless DCENT_BCB100_ACCEPT_UNVERIFIED=1; pic_address / plug_detect_gpio / enable_gpio are unprobed (None).",
                "No Buildroot variant, no SD-card builder, no bench unit — entire family is hardware-acquisition-gated (Tier-1 procurement).",
            ),
            next_steps=(
                "Acquire a physical BCB100; capture the STM32MP15 boot chain, /dev/ttySTM0..3 chain-UART mapping, PSU + the ASSUMED Dspic33Ep voltage controller, and eMMC layout.",
                "A paper RE pass on the upstream braiins/BCB100 open-hw schematics is the only pre-hardware unblock.",
            ),
            verdict="blocked",
        ),
    )


def build_flash_readiness_dict() -> dict[str, object]:
    """Return a machine-readable flash readiness document."""

    rows = build_flash_readiness()
    return {
        "schema_version": 1,
        "kind": "flash_readiness",
        "rows": [row.to_dict() for row in rows],
    }


def build_install_readiness_dict() -> dict[str, object]:
    """Install-path matrix projection for ``dcent support --install-readiness``.

    Same underlying rows as flash readiness, with explicit install-path
    vocabulary fields and a campaign pointer. Schema is additive (v1).
    """

    rows = build_flash_readiness()
    return {
        "schema_version": 1,
        "kind": "install_readiness",
        "campaign": "internal development notes",
        "matrix": "internal development notes",
        "aggregate_public_install_go": False,
        "rows": [row.to_dict() for row in rows],
    }
