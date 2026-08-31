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
from typing import Optional

from dcent_toolbox.core.am2_xilinx_recovery import AM2_XILINX_RECOVERY_PROFILES
from dcent_toolbox.core.am2_xilinx_held_media_census import (
    XilinxHeldMediaProfile,
    held_xilinx_media_profiles,
)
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
    # Additive operator-routing vocabulary. Evidence-route authority is scoped
    # to the named package/recovery analyzer and must not be read as a verdict
    # on a separate DCENT install route in the same row.
    route_kind: str = ""
    dcent_route_kind: str = ""
    evidence_route_kind: str = ""
    proof_ceiling: str = ""
    evidence_route_host_file_materialization_available: bool = False
    evidence_route_device_contact_authorized: bool = False
    evidence_route_network_contact_authorized: bool = False
    evidence_route_block_device_write_authorized: bool = False
    evidence_route_persistent_install_authorized: bool = False
    install_route_available: Optional[bool] = None
    # P0 S19k honesty (optional; empty for other rows).
    customer_writable: Optional[bool] = None
    flash_allowed: Optional[bool] = None
    route_status: str = ""
    mining_claimed: Optional[bool] = None
    track_labels: tuple[str, ...] = ()
    route_aliases: tuple[str, ...] = ()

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
            "route_kind": self.route_kind,
            "dcent_route_kind": self.dcent_route_kind,
            "evidence_route_kind": self.evidence_route_kind,
            "proof_ceiling": self.proof_ceiling,
            "evidence_route_host_file_materialization_available": (
                self.evidence_route_host_file_materialization_available
            ),
            "evidence_route_device_contact_authorized": (
                self.evidence_route_device_contact_authorized
            ),
            "evidence_route_network_contact_authorized": (
                self.evidence_route_network_contact_authorized
            ),
            "evidence_route_block_device_write_authorized": (
                self.evidence_route_block_device_write_authorized
            ),
            "evidence_route_persistent_install_authorized": (
                self.evidence_route_persistent_install_authorized
            ),
            "install_route_available": self.install_route_available,
            "customer_writable": self.customer_writable,
            "flash_allowed": self.flash_allowed,
            "route_status": self.route_status,
            "mining_claimed": self.mining_claimed,
            "track_labels": list(self.track_labels),
            "route_aliases": list(self.route_aliases),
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


def _amlogic_package_readiness_row(
    *,
    model: str,
    board_target: str,
    package_target: str,
    route_ids: tuple[str, ...] = (),
    install_authorized: bool,
    native_image: str = "",
) -> FlashReadinessRow:
    """Describe one exact A113D package lane without inventing SD authority."""

    artifacts = (
        f"expected build output: dcentos/output/dcentos-sysupgrade-{package_target}.tar",
    )
    if native_image:
        artifacts += (f"expected extraction output: dcentos/output/{native_image}",)

    if install_authorized:
        toolbox_state = "exact-route-selection-lab-only"
        verdict = "lab-only"
        policy_blocker = (
            "The typed package lane is lab-only; destructive execution still requires "
            "an exact observed PCB/SoC/source-firmware/lock-epoch/geometry tuple, "
            "restore evidence, and the separately gated installer."
        )
    else:
        toolbox_state = "package-only-install-denied"
        verdict = "package-only"
        policy_blocker = (
            "The typed hardware policy denies persistent installation for this target; "
            "the package is an offline engineering artifact only."
        )

    return FlashReadinessRow(
        model=model,
        control_board="Amlogic A113D / AMLCtrl",
        board_family="amlogic",
        board_target=board_target,
        toolbox_state=toolbox_state,
        toolbox_routes=_routes(*route_ids) if route_ids else (),
        sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
        sdcard_commands=(),
        artifacts=artifacts,
        blockers=(
            "STRUCTURAL: Amlogic BootROM SDC-burn is AES-signed by per-SoC OTP; "
            "ordinary DCENT_OS SD boot is not an installation rail for this controller.",
            policy_blocker,
            "Package validation or extraction is not a hardware identity, flash, boot, "
            "rollback, or mining witness.",
        ),
        next_steps=(
            "Run dcent amlogic-route --template, collect the exact no-contact evidence "
            "fields, then run dcent amlogic-route --evidence <board.json>.",
            "Use the package only at the proof level returned by the typed selector; "
            "never infer the PCB from the miner model.",
        ),
        verdict=verdict,
        public_install_state=toolbox_state,
        install_path_class=(
            "Experimental guarded rootfs-window (hardware witness pending)"
            if install_authorized
            else "Experimental package only; install denied"
        ),
        install_route_available=install_authorized,
        sd_boot_class="Structurally not applicable",
        toolbox_install_class=(
            "Exact no-contact route selector; destructive lab gate remains separate"
            if install_authorized
            else "No persistent install authority"
        ),
    )


def _am3_bb_vendor_evidence_row(
    *,
    model: str,
    board_target: str,
    archive: str,
    image_sha256: str,
    boot_bin_sha256: str,
    stock_recovery_held: bool,
) -> FlashReadinessRow:
    """Expose an exact vendor host artifact without inventing a DCENT route."""

    analyze = (
        f"dcent package am3-bb-evidence {board_target} --corpus-root <dcent-projects-root> --json"
    )
    materialize = (
        f"dcent package am3-bb-evidence {board_target} "
        "--corpus-root <dcent-projects-root> --vendor-image-output "
        "<new-vendor.img> --accept-vendor-artifact --json"
    )
    recovery_blocker = (
        "The exact held stock sd2nand archive is destructive and supplies no "
        "backup, post-write readback, or rollback transaction."
        if stock_recovery_held
        else "No exact held stock S19-88 BeagleBone sd2nand recovery archive exists."
    )
    return FlashReadinessRow(
        model=model,
        control_board="AM335x BeagleBone BB",
        board_family="am3-bb",
        board_target=board_target,
        toolbox_state="vendor-host-artifact-evidence-only",
        toolbox_routes=(),
        sdcard_state="exact-held-vendor-image-verified-host-materializer-only",
        sdcard_commands=(analyze, materialize),
        artifacts=(
            archive,
            f"exact vendor raw image SHA256 {image_sha256}",
            f"model-bound vendor boot.bin SHA256 {boot_bin_sha256}",
        ),
        blockers=(
            "The verified bytes are VNish vendor firmware, not a DCENT_OS payload "
            "or DCENT install artifact.",
            "The boot.bin is model-specific; a shared AM335x kernel/DTB does not "
            "authorize S19/S19j/S19j Pro inheritance.",
            recovery_blocker,
            f"No exact DCENT_OS payload and hardware contract exists for {board_target}.",
            "No target-witnessed backup/readback/rollback transaction authorizes NAND writes.",
        ),
        next_steps=(
            f"Run {analyze} to re-verify the exact held archive and raw image.",
            "Use the acknowledged materializer only for a new regular host file; "
            "do not present it as DCENT_OS or pass it to an install route.",
            "Implement an exact DCENT payload/hardware contract and prove cold boot, "
            "recovery, and rollback before proposing removable-media authority.",
        ),
        verdict="vendor-host-artifact-only",
        public_install_state="evidence-only-no-dcent-install-authority",
        install_path_class="Exact vendor evidence/materialization only; no DCENT payload",
        sd_boot_class="Vendor image structurally verified; DCENT boot not implemented",
        toolbox_install_class="No DCENT install route",
        route_kind="vendor-host-artifact",
        dcent_route_kind="none",
        evidence_route_kind="vendor-host-artifact",
        proof_ceiling=(
            "Exact held vendor archive, raw image, MBR, and target-bound boot artifact; "
            "not a DCENT image, boot witness, block-device write, or persistent install."
        ),
        evidence_route_host_file_materialization_available=True,
        install_route_available=False,
    )


def _xilinx_recovery_only_row(
    *,
    model: str,
    board_target: str,
    exact_recovery_profile: str = "",
    materializable: bool = True,
) -> FlashReadinessRow:
    """Expose exact recovery bytes and the codec-backed DCENT SD path."""

    if exact_recovery_profile:
        profile = AM2_XILINX_RECOVERY_PROFILES[exact_recovery_profile]
        payload_target = profile.dcent_build_target
        source_option = (
            ""
            if profile.source_relative or profile.default_raw_relative
            else " --source <exact-pinned-source>"
        )
        commands: tuple[str, ...] = ()
        if materializable and payload_target:
            dcent_command = (
                f"dcent sdcard xilinx-dcent --board-target {exact_recovery_profile}"
                f"{source_option} --payload-board-target {payload_target} --ramdisk "
                f"<dcent-{payload_target}-ramdisk.uimg> --output <new-dcent.img>"
            )
            producer_command = (
                "python dcentos/scripts/build_am2_xilinx_legacy_ramdisk.py "
                f"--build-target {payload_target} --rootfs-cpio-gz "
                "<buildroot-rootfs.cpio.gz> --output "
                f"<dcent-{payload_target}-ramdisk.uimg> --execute"
            )
            commands = (
                producer_command,
                f"{dcent_command} --dry-run",
                f"{dcent_command} --observed-hardware-target "
                "<independently-observed-exact-target> --accept-experimental-xilinx-media",
                f"dcent recovery xilinx {exact_recovery_profile} --json",
                f"dcent recovery xilinx {exact_recovery_profile} --output "
                "<new-regular.img> --execute --acknowledge-vendor-nand-installer",
            )
            state = "exact-xilinx-dcent-host-artifact-implemented-boot-unauthorized"
        elif materializable:
            commands = (
                f"dcent recovery xilinx {exact_recovery_profile} --json",
                f"dcent recovery xilinx {exact_recovery_profile} --output "
                "<new-regular.img> --execute --acknowledge-vendor-nand-installer",
            )
            state = "exact-xilinx-codec-verified-no-dcent-build-target"
        else:
            commands = (f"dcent recovery xilinx {exact_recovery_profile} --json",)
            state = "exact-loose-files-verified-first-stage-missing"
        artifact_note = (
            "hash-pinned target-bound vendor image plus exact reversible payload codec"
            if materializable
            else "hash-pinned target-specific vendor kernel/DTB/ramdisk/capsule; BOOT.bin absent"
        )
    else:
        commands = (
            f"dcent recovery media {board_target}",
            f"dcent recovery media {board_target} --output <regular-image-path>",
        )
        state = "vendor-recovery-image-held"
        artifact_note = "hash-pinned held vendor recovery image; emitted only on request"

    if exact_recovery_profile and materializable and payload_target:
        return FlashReadinessRow(
            model=model,
            control_board="Xilinx Zynq AM2 (exact target profile)",
            board_family="am2",
            board_target=board_target,
            toolbox_state="experimental-dcent-external-media-codec-ready-payload-required",
            toolbox_routes=(),
            sdcard_state=state,
            sdcard_commands=commands,
            artifacts=(
                artifact_note,
                f"required target-bound DCENT legacy ramdisk: {payload_target}",
            ),
            blockers=(
                "The exact BOOT.BIN sparse codec and runtime RSA-verifier patch are statically proven; physical cold boot is not yet witnessed.",
                "A target-bound DCENT ARM/gzip/newc management ramdisk with idle-first policy is required and is validated internally before output.",
                "The vendor detached signature is intentionally preserved stale; the exact BOOT.BIN patch-to-success precedes transform/boot dispatch.",
                "The controller PCB/SoC must be positively matched to the exact profile before writing or booting media.",
                "External boot requires the SD card to remain inserted; vendor NAND execution and persistent storage mutation are barred.",
            ),
            next_steps=(
                f"Build the idle-first DCENT ramdisk for {payload_target}, then run the first command as a no-output/no-device proof.",
                "Generate the Experimental image with explicit acknowledgement; add --device <sd-device> only after verifying the removable disk identity.",
                "Capture UART/console, management startup, reboot, and card-removal rollback during the hardware beta witness.",
            ),
            verdict="experimental-external-media-builder-implemented-payload-witness-pending",
            public_install_state="experimental-sd-builder-implemented-target-payload-required",
            install_path_class="Experimental DCENT external-media boot; persistent install barred",
            sd_boot_class="Exact codec/bypass implemented; cold boot pending",
            toolbox_install_class="Guarded build + optional removable-media writer",
        )

    return FlashReadinessRow(
        model=model,
        control_board="Xilinx Zynq AM2 (exact target profile)",
        board_family="am2",
        board_target=board_target,
        toolbox_state="vendor-recovery-media-only",
        toolbox_routes=(),
        sdcard_state=state,
        sdcard_commands=commands,
        artifacts=(artifact_note,),
        blockers=(
            "No DCENT_OS BoardDesc/build target is registered for this exact Xilinx controller/SKU tuple; the reversible codec alone does not authorize a relabelled payload.",
            "The producer verifies target-unique vendor bytes and emits only a new regular file; it never opens a block device and does not prove physical boot.",
            "Booting a materialized modern Xilinx image may run its original vendor NAND installer; DCENT payload substitution is forbidden until an exact target-bound build is registered.",
            "Vendor recovery media is not a DCENT_OS install, persistent-write, rollback, or mining claim.",
        ),
        next_steps=(
            f"Run {commands[0]} to verify the exact held source without output or device contact.",
            "Capture exact controller identity and a cold-boot recovery witness before registering a DCENT_OS board target.",
        ),
        verdict="recovery-only-boot-unproven",
        public_install_state="vendor-recovery-only-no-dcentos-target",
        install_path_class="Vendor recovery media only; DCENT_OS target absent",
        sd_boot_class="Recovery image held; physical boot unproven",
        toolbox_install_class="No DCENT_OS install route",
    )


def _xilinx_held_media_evidence_row(
    profile: XilinxHeldMediaProfile,
) -> FlashReadinessRow:
    """Expose an exact held archive without promoting it to recovery media."""

    command = f"dcent recovery xilinx-held {profile.board_target} --json"
    if profile.archive_format == "single-bmu":
        evidence_state = "exact-held-single-bmu-header-component-hashes-only"
        structure_blocker = (
            "Archive identity, bounded single-BMU structure, and component hashes do not "
            "prove the exact physical controller, boot chain, payload compatibility, or "
            "NAND behavior."
        )
    else:
        evidence_state = "exact-held-vendor-archive-outer-metadata-only"
        structure_blocker = (
            "Archive identity and outer member metadata do not prove the exact physical "
            "controller, SD selector, boot chain, signature trust, or NAND behavior."
        )
    return FlashReadinessRow(
        model=profile.model,
        control_board="Xilinx Zynq AM2 (held-media evidence only)",
        board_family="am2",
        board_target=profile.board_target,
        toolbox_state="host-evidence-analyzer-only",
        toolbox_routes=(),
        sdcard_state=evidence_state,
        sdcard_commands=(command,),
        artifacts=(
            f"{profile.relative_path} ({profile.size_bytes} bytes; SHA256 {profile.sha256})",
        ),
        blockers=(
            profile.evidence_ceiling,
            structure_blocker,
            "No member extraction, media materialization, block-device write, vendor-installer execution, DCENT payload substitution, or persistent install is authorized.",
        ),
        next_steps=(
            f"Run {command} to verify the exact held archive without extracting or contacting hardware.",
            "Implement a target-specific inner-image/boot/signature analyzer before considering artifact materialization; require an exact controller witness before beta boot testing.",
        ),
        verdict="held-vendor-media-evidence-only",
        public_install_state="evidence-analyzer-only-no-install-authority",
        install_path_class="Held vendor archive evidence only; DCENT_OS target absent",
        sd_boot_class="Archive verified; boot and media semantics unproven",
        toolbox_install_class="No DCENT_OS install authority",
    )


def _cv1835_variant_evidence_row(
    *, model: str, board_target: str, exact_held_components: bool
) -> FlashReadinessRow:
    """Expose exact CV1835 held evidence without inventing eMMC authority."""

    command = "dcent package cv1835-variant-evidence --json"
    if exact_held_components:
        toolbox_state = "host-evidence-analyzer-only"
        artifacts = (
            "exact model-scoped CV1835 runtime overlay",
            "exact model-scoped CV1835 eMMC recovery components",
        )
        evidence_blocker = (
            "The held archive proves model-scoped runtime and recovery component bytes, "
            "but not physical controller identity, bootstrap transport, signature trust, "
            "backup/readback, rollback, or a standalone recovery image."
        )
        verdict = "exact-held-components-install-denied"
    else:
        toolbox_state = "exact-negative-control-no-cv-artifact"
        artifacts = ()
        evidence_blocker = (
            "The held exact-model artifact is for another controller family; no "
            "model-scoped CV1835 runtime or recovery artifact is held."
        )
        verdict = "exact-cv-artifact-gap"
    return FlashReadinessRow(
        model=model,
        control_board="Cvitek CV1835",
        board_family="cv1835",
        board_target=board_target,
        toolbox_state=toolbox_state,
        toolbox_routes=(),
        sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
        sdcard_commands=(command,),
        artifacts=artifacts,
        blockers=(
            "STRUCTURAL: Cvitek CV1835 BootROM is eMMC-first; ordinary SD-card installation is not a hardware rail.",
            evidence_blocker,
            "The evidence analyzer cannot contact a unit, start a runtime, write eMMC, or authorize installation/recovery.",
        ),
        next_steps=(
            f"Run {command} to verify the exact held evidence and per-model gaps.",
            "Capture the exact physical subtype/fw-info/device-tree/eMMC tuple, then prove a bounded bootstrap, backup, readback, and rollback contract.",
        ),
        verdict=verdict,
        public_install_state=verdict,
        install_path_class="Host evidence analysis only; OS install denied",
        sd_boot_class="Structurally not applicable",
        toolbox_install_class="No install or recovery-write authority",
    )


def _am1_s9se_detect_only_row() -> FlashReadinessRow:
    """Ctrl_C43 / BM1393 is not the classic S9 install path."""

    return FlashReadinessRow(
        model="Antminer S9 SE",
        control_board="Ctrl_C43 / XC7Z007S 256 MiB",
        board_family="am1",
        board_target="am1-s9se",
        toolbox_state="detect-only-no-install-authority",
        toolbox_routes=(),
        sdcard_state="not-the-classic-s9-sd-path",
        sdcard_commands=(),
        artifacts=(),
        blockers=(
            "Ctrl_C43 / BM1393 is not the classic S9 (XC7Z010 / BM1387 / 63 chips).",
            "PWM pin 4 is dead: connecting it stops Noctuas. Leave it lifted.",
            "No DCENT_OS executor. ChipRegistry stays undriveable for 0x1393. FLASH denied.",
        ),
        next_steps=(
            "Keep the unit classified as am1-s9se, never am1-s9.",
            "Enumeration-only live capture is operator-gated; mining and NAND stay refused.",
        ),
        verdict="detect-only-no-install-authority",
        public_install_state="no-public-install",
        install_path_class="Detect only; no install authority",
        sd_boot_class="Not the classic S9 SD path; no image",
        toolbox_install_class="No persistent install authority",
        customer_writable=False,
        flash_allowed=False,
        route_status="FLASH_NOT_YET",
    )


def _am1_s9k_detect_only_row() -> FlashReadinessRow:
    """Expose exact S9k silicon/population evidence without inventing a carrier."""

    return FlashReadinessRow(
        model="Antminer S9k",
        control_board="Xilinx Zynq; exact production revision unresolved",
        board_family="am1",
        board_target="am1-s9k",
        toolbox_state="detect-only-no-install-mechanism",
        toolbox_routes=(),
        sdcard_state="no-model-bound-dcent-image",
        sdcard_commands=(),
        artifacts=(),
        blockers=(
            "Held S9k miner bytes prove BM1393 and 60 chips per chain, not the production carrier or PSU contract.",
            "No model-bound DCENT_OS image, runtime executor, or recoverable install mechanism exists yet.",
        ),
        next_steps=(
            "Keep explicit S9k identities classified as am1-s9k, never classic am1-s9 or S9 SE.",
            "Recover the controller, voltage, cooling, reset, and storage contracts before implementing a writer.",
        ),
        verdict="detect-only-no-install-mechanism",
        public_install_state="no-install-mechanism",
        install_path_class="Detect only; no compatible artifact/install mechanism",
        sd_boot_class="No model-bound image",
        toolbox_install_class="Unavailable because no mechanism exists, not because live validation is missing",
        customer_writable=False,
        flash_allowed=False,
        route_status="FLASH_NOT_YET",
    )


def _am1_sibling_evidence_row(
    *,
    model: str,
    board_target: str,
    control_board: str,
    identity_gap: str,
    route_ids: tuple[str, ...] = (),
) -> FlashReadinessRow:
    """Expose bounded AM1 sibling analysis and Experimental host output."""

    return FlashReadinessRow(
        model=model,
        control_board=control_board,
        board_family="am1",
        board_target=board_target,
        toolbox_state="experimental-host-artifact-builder-untrusted-source",
        toolbox_routes=_routes(*route_ids) if route_ids else (),
        sdcard_state="typed-bundle-host-image-builder-media-write-denied",
        sdcard_commands=(
            f"dcent sdcard am1-sibling-artifact --board-target {board_target} --bundle <typed-bundle> --json",
            f"dcent sdcard am1-sibling-artifact --board-target {board_target} --bundle <typed-bundle> --output <new-regular.img>",
            f"dcent package am1-sibling-evidence {board_target} --json",
        ),
        artifacts=(
            "Experimental regular FAT image plus SHA256-bound sidecar manifest when a complete typed bundle is supplied",
        ),
        blockers=(
            identity_gap,
            "No independently hash-pinned, model-and-controller-bound FSBL/bitstream/U-Boot/kernel/DTB/rootfs bundle is held.",
            "A self-declared typed bundle authorizes only Experimental regular-file image generation; it cannot authorize block-device writing or operator boot.",
        ),
        next_steps=(
            f"Run dcent package am1-sibling-evidence {board_target} to print the exact local evidence gap without device contact.",
            f"Run dcent sdcard am1-sibling-artifact --board-target {board_target} --bundle <typed-bundle> --json before requesting host image output.",
            "Independently pin the complete bundle and exact controller selector/load contract, then cold-boot with UART capture before considering raw-card authority.",
        ),
        verdict="experimental-host-artifact-only-untrusted-source",
        public_install_state="experimental-host-artifact-only-no-media-write-authority",
        install_path_class="Experimental host artifact; no install authority",
        sd_boot_class="Artifact builder implemented; trusted bundle, physical selector, and cold boot pending",
        toolbox_install_class="No raw-media or persistent install authority",
    )


def _am1_legacy_external_media_row(
    *,
    model: str,
    board_target: str,
    runtime_ceiling: str,
) -> FlashReadinessRow:
    """Expose an exact, writable, but still unwitnessed Experimental SD route."""

    return FlashReadinessRow(
        model=model,
        control_board="Xilinx Zynq AM1 / C5-class",
        board_family="am1",
        board_target=board_target,
        toolbox_state="experimental-host-artifact-builder",
        toolbox_routes=(),
        sdcard_state="experimental-image-and-guarded-media-writer-ready",
        sdcard_commands=(
            f"dcent sdcard am1-artifact --board-target {board_target} --bundle <exact-bundle> --json",
            f"dcent sdcard am1-artifact --board-target {board_target} --bundle <exact-bundle> --output <new-regular.img>",
            "dcent sdcard write <new-regular.img> --device <sd-device>",
        ),
        artifacts=("exclusive-created regular FAT image plus SHA256-bound manifest",),
        blockers=(
            "The exact held model recovery archive and common AM1 boot/load contract authorize host artifact generation only.",
            "The physical SD selector position is not independently pinned for this exact PCB/model tuple.",
            runtime_ceiling,
            "Cold boot, runtime mining, and the exact physical selector remain unwitnessed; persistent NAND mutation is not part of this boot-only route.",
        ),
        next_steps=(
            f"Run dcent sdcard am1-artifact --board-target {board_target} --bundle <exact-bundle> --json to verify every input hash without output.",
            "Write only to an operator-selected removable device through the guarded writer; OS disks are refused.",
            "Bench-confirm the exact physical selector and cold-boot with UART capture to advance beyond Experimental.",
        ),
        verdict="experimental-removable-boot-route-ready",
        public_install_state="experimental-installable-unwitnessed",
        install_path_class="Experimental removable boot; NAND untouched",
        sd_boot_class="Artifact and guarded writer implemented; selector/cold boot pending",
        toolbox_install_class="Experimental installable with explicit acknowledgement",
        customer_writable=True,
        flash_allowed=True,
        route_status="EXPERIMENTAL",
    )


def build_flash_readiness() -> tuple[FlashReadinessRow, ...]:
    """Return the current flash readiness rows for active DCENT_OS lanes.

    The order is intentional: mature S9 first, then requested ESP targets,
    then Antminer lanes by generation/control board. Rows are conservative and
    should not be promoted unless the corresponding support facts, SD tooling,
    and live evidence agree.
    """

    rows = (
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
                "dcent sdcard install --board-target am1-s9 --payload <s9-boot-dir> --dry-run",
                "dcent sdcard install --board-target am1-s9 --payload <s9-boot-dir> --device <sd-device>",
            ),
            artifacts=(
                "dcentos/output/beta-xil-20260617/DCENTOS_XIL1_S9_beta20260617.tar",
            ),
            blockers=(
                "Public production release still requires immutable HTTPS artifact publication.",
                "Witnessed clean-unit live-install capstone evidence is still required.",
            ),
            next_steps=(
                "Use dcent install with the S9 sysupgrade tar for Toolbox flashing.",
                "Use dcent sdcard install for pinned native removable boot and keep the card inserted; sd_nand_install.sh is a zero-mutation compatibility stub, not an install route.",
            ),
            verdict="route-ready-capstone-gated",
            public_install_state="route-ready-public-artifact-live-capstone-gated",
            install_path_class="Public Beta Supported (SD-try + artifact); NAND live capstone open",
            sd_boot_class="Public Beta Supported (boot-only; keep card)",
            toolbox_install_class="Public Beta Supported (operator-gated live capstone)",
        ),
        _am1_legacy_external_media_row(
            model="Antminer S9i",
            board_target="am1-s9i",
            runtime_ceiling=(
                "Capture-first management only; S9i voltage-controller identity and cold boot are unwitnessed."
            ),
        ),
        _am1_legacy_external_media_row(
            model="Antminer S9j",
            board_target="am1-s9j",
            runtime_ceiling=(
                "Capture-first management only; S9j voltage-controller identity and cold boot are unwitnessed."
            ),
        ),
        _am1_s9se_detect_only_row(),
        _am1_s9k_detect_only_row(),
        _am1_legacy_external_media_row(
            model="Antminer S9D / S9 Dual",
            board_target="am1-s9d",
            runtime_ceiling=(
                "S9D dual-bus runtime topology and safe-idle behavior are not proven."
            ),
        ),
        _am1_legacy_external_media_row(
            model="Antminer T9+",
            board_target="am1-t9plus",
            runtime_ceiling=(
                "T9+ chain topology, GPIO, voltage control, and safe-idle behavior are not proven."
            ),
        ),
        _am1_sibling_evidence_row(
            model="Antminer S11",
            board_target="am1-s11",
            control_board="Xilinx 7010 or Xilinx 7007",
            identity_gap=(
                "First-party evidence identifies two distinct S11 controller variants; "
                "a model-only image cannot safely cover both."
            ),
            route_ids=("stock-am1-s11-evidence-gap",),
        ),
        _am1_sibling_evidence_row(
            model="Antminer S15",
            board_target="am1-s15",
            control_board="Ctrl_C43 / XC7Z007SCLG225",
            identity_gap=(
                "First-party imagery proves Ctrl_C43, XC7Z007SCLG225, and a TF "
                "socket; the resident DTB and physical SD selector remain unresolved."
            ),
            route_ids=("stock-am1-s15-evidence-gap",),
        ),
        _am1_sibling_evidence_row(
            model="Antminer T15",
            board_target="am1-t15",
            control_board="unresolved",
            identity_gap=(
                "No first-party T15 controller identity or model-bound native boot/recovery "
                "artifact is pinned in the held corpus."
            ),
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
            model="Antminer S17",
            control_board="Xilinx Zynq AM2",
            board_family="am2",
            board_target="am2-s17",
            toolbox_state="package-only-host-artifact-plus-exact-recovery-analysis",
            toolbox_routes=_routes("stock-am2-s17-evidence-gap"),
            sdcard_state="exact-loose-files-verified-first-stage-missing",
            sdcard_commands=("dcent recovery xilinx am2-xil-s17 --json",),
            artifacts=("exact S17 vendor kernel/DTB/ramdisk/capsule set",),
            blockers=(
                "The exact donor enables a package-only host artifact; it grants no runtime, update, or install authority.",
                "Stock S17 remains a named evidence-gap route.",
                "The exact held S17 recovery capsule lacks BOOT.bin/FSBL/U-Boot, so it cannot be materialized as removable recovery media.",
                "No live S17 unit has proven persistent DCENT_OS flash, removable boot, or restore-to-stock.",
            ),
            next_steps=(
                "Validate the exact package-only artifact offline; do not execute it on a miner.",
                "Use dcent recovery xilinx am2-xil-s17 --json for exact no-output evidence analysis.",
                "Acquire a BM1397 S17 bench unit and independently pin the first-stage loader before removable-media work.",
            ),
            verdict="package-only-recovery-analysis-no-execution",
            public_install_state="package-only-stock-evidence-gap-recovery-analysis",
            install_path_class="Package-only host artifact; no runtime or first install",
            sd_boot_class="Exact recovery members verified; first-stage loader absent",
            toolbox_install_class="No runtime or persistent install authority",
        ),
        FlashReadinessRow(
            model="Antminer S17 Pro",
            control_board="Xilinx Zynq AM2",
            board_family="am2",
            board_target="am2-s17p",
            toolbox_state="experimental-sd-builder",
            toolbox_routes=(),
            sdcard_state="builder-implemented-boot-unproven",
            sdcard_commands=(
                "dcent sdcard am2-build --board-target am2-s17p --dry-run",
                "dcent sdcard am2-build --board-target am2-s17p --device <sd-device> --accept-lab-media",
            ),
            artifacts=("expected build output: dcentos/output/dcentos-s17p-sd.img",),
            blockers=(
                "The S17 Pro host builder uses the exact held, SHA256-pinned AM2/S17 donor, but no matching detached donor signature is held and cold boot remains unwitnessed.",
                "The generated image is removable-media Experimental/management-only evidence, not a NAND installer or native-mining claim.",
                "No S17 Pro-specific runtime or persistent first-install route is admitted by model inheritance.",
            ),
            next_steps=(
                "Use dcent sdcard am2-build --board-target am2-s17p --dry-run to validate the pinned donor and local runtime without device contact.",
                "Acquire an exact BM1397 S17 Pro bench unit and witness removable-media cold boot, UIO, I2C, dsPIC, /proc/mtd, rollback, and mining before promotion.",
            ),
            verdict="experimental-sd-boot-unproven",
            public_install_state="sd-builder-implemented-runtime-not-inherited",
            install_path_class="Experimental removable-media builder; no first install",
            sd_boot_class="Experimental (builder implemented; cold boot unproven)",
            toolbox_install_class="No persistent first-install authority",
        ),
        _xilinx_recovery_only_row(
            model="Antminer T17",
            board_target="am2-xil-t17",
            exact_recovery_profile="am2-xil-t17",
            materializable=False,
        ),
        FlashReadinessRow(
            model="Antminer S19",
            control_board="Xilinx Zynq AM2 (base S19 evidence gap)",
            board_family="am2",
            board_target="am2-s19",
            toolbox_state="evidence-gap-plus-exact-vendor-codec-analysis",
            toolbox_routes=_routes("stock-am2-s19-evidence-gap"),
            sdcard_state="exact-xilinx-codec-verified-no-dcent-build-target",
            sdcard_commands=(
                "dcent recovery xilinx am2-xil-s19 --json",
                "dcent recovery xilinx am2-xil-s19 --output <new-regular.img> --execute --acknowledge-vendor-nand-installer",
            ),
            artifacts=(
                "exact archive-labelled S19 Xilinx vendor image and reversible payload codec",
            ),
            blockers=(
                "Plain S19 has a named AM2 evidence-gap route, but no dedicated base-S19 bench unit has proven cold boot, mining, rollback, or persistent flash.",
                "Firmware corpus evidence also names AML and BB S19 bins, so Plain S19 must not be inferred from S19 Pro or S19j Pro support.",
                "The external-media codec is implemented and statically verifies the RSA bypass, but no base-S19 DCENT BoardDesc/build target or target-bound payload exists; relabelled substitution is refused.",
            ),
            next_steps=(
                "Capture exact model, SoC, HWID, /proc/mtd, board files, cold boot, accepted shares, and rollback evidence.",
                "Keep the route non-writing until the base-S19 bench evidence promotes stock-am2-s19-evidence-gap.",
            ),
            verdict="runtime-evidence-gap-vendor-codec-analysis-only",
            public_install_state="vendor-recovery-only-no-dcentos-target",
            install_path_class="Vendor recovery/codec evidence only; base-S19 target absent",
            sd_boot_class="Exact vendor codec implemented; DCENT substitution refused",
            toolbox_install_class="No DCENT_OS external-media or persistent install route",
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
            sdcard_commands=(
                "dcent sdcard am2-build",
                "python dcentos/scripts/build_am2_xilinx_legacy_ramdisk.py --build-target am2-s19pro --rootfs-cpio-gz <buildroot-rootfs.cpio.gz> --output <dcent-am2-s19pro-ramdisk.uimg> --execute",
                "dcent sdcard xilinx-dcent --board-target am2-xil-s19pro --source <exact-pinned-source> --payload-board-target am2-s19pro --ramdisk <dcent-am2-s19pro-ramdisk.uimg> --output <new-dcent.img> --dry-run",
                "dcent sdcard xilinx-dcent --board-target am2-xil-s19pro --source <exact-pinned-source> --payload-board-target am2-s19pro --ramdisk <dcent-am2-s19pro-ramdisk.uimg> --output <new-dcent.img> --observed-hardware-target <independently-observed-exact-target> --accept-experimental-xilinx-media",
                "dcent recovery xilinx am2-xil-s19pro --json",
            ),
            artifacts=("dcentos/output/dcentos-s19pro-sd.img",),
            blockers=(
                "S19 Pro-specific persistent NAND flash not yet performed "
                "(native cold-boot mining is proven on lab unit, 2026-04-10).",
                "Vendor-to-DCENT_OS first install has no authenticated, "
                "versioned first-install capsule for writer/tool/key closure "
                "or persistent-state migration. Historical lab unit proof covered "
                "an earlier "
                "writer and does not authorize the current bytes.",
                "Operator-Ed25519-signed package gate (shared with "
                "am2-s19jpro-zynq) — unsigned persistent flash refused.",
                "The S19 Pro SD image is a lab boot artifact, not a NAND installer.",
                "The alternate exact vendor-loader codec path is implemented and target-bound, but its cold boot remains unwitnessed.",
                "The filtered init surface is byte-verified, but release provenance, early-init failure semantics, and operator boot authority remain open.",
            ),
            next_steps=(
                "Use runtime-only DCENT_Toolbox deploys for live mining validation.",
                "Implement and offline-prove the vendor first-install capsule "
                "before any S19 Pro persistent install attempt.",
                "Use AM2 SD drill only as a removable-media lab exercise with rollback evidence.",
            ),
            verdict="runtime-lab-only",
        ),
        FlashReadinessRow(
            model="Antminer S19j Pro",
            control_board="Xilinx Zynq AM2",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            toolbox_state="self-update-lab-gated",
            toolbox_routes=_routes(
                "braiinsos-am2-s19jpro-zynq-runtime",
                "braiinsos-am2-s19jpro-zynq-persistent-lab",
                "dcentos-am2-s19jpro-zynq-runtime",
                "dcentos-am2-s19jpro-zynq-persistent-lab",
            ),
            # A host-complete bundle exists under releases/am2-sd/, but its
            # release signature is not proof that the substituted payload is
            # trusted by the exact target boot chain. Pre-init safety and an
            # operator boot authorization are still open.
            sdcard_state="artifact-generated-signature-untrusted-boot-blocked",
            sdcard_commands=(
                "python dcentos/scripts/build_am2_xilinx_legacy_ramdisk.py --build-target am2-s19j --rootfs-cpio-gz <buildroot-rootfs.cpio.gz> --output <dcent-am2-s19j-ramdisk.uimg> --execute",
                "dcent sdcard xilinx-dcent --board-target am2-xil-s19jpro --source <exact-pinned-source> --payload-board-target am2-s19j --ramdisk <dcent-am2-s19j-ramdisk.uimg> --output <new-dcent.img> --dry-run",
                "dcent sdcard xilinx-dcent --board-target am2-xil-s19jpro --source <exact-pinned-source> --payload-board-target am2-s19j --ramdisk <dcent-am2-s19j-ramdisk.uimg> --output <new-dcent.img> --observed-hardware-target <independently-observed-exact-target> --accept-experimental-xilinx-media",
                "bash dcentos/scripts/stage_am2_sd_artifacts.sh --artifacts-dir <boot-feed>",
                "bash dcentos/scripts/build_am2_s19jpro_sd_disk_image.sh --payload-tar <XIL3.tar> --artifacts <dir>",
                "bash dcentos/scripts/package_am2_sd_release.sh --image <complete.img> --label <slug> --require-complete",
                "releases/am2-sd/am2-s19jpro-sd-recovery-lab-complete/ (host-built legacy bundle; release signature is not target boot-chain trust)",
                "dcent recovery xilinx am2-xil-s19jpro --json",
            ),
            artifacts=(
                "dcentos/output/beta-xil-20260617/DCENTOS_XIL3_S19jPro_beta20260617.tar",
                "dcentos/releases/am2-sd/am2-s19jpro-sd-recovery-lab-complete/dcentos-am2-s19jpro-sd-recovery-lab-complete.img",
            ),
            blockers=(
                "Signed sysupgrade tar exists locally (XIL3 beta20260617); "
                "unsigned packages are still refused for persistent write.",
                "DCENT_OS-source self-update requires a CLEAN unit: full-NAND "
                "readback_verified + restore_action_proof.verified=true before "
                "TARGET_SYSUPGRADE. Home unit lab unit (EEPROM 0x51 / dsPIC 0x22) is "
                "NOT public install GO evidence.",
                "BraiinsOS/VNish/LuxOS first install is EVIDENCE-GAP: the "
                "authenticated first-install capsule, exact source-mode "
                "preflight, and /overlay-to-/data migration do not exist. No "
                "vendor-source upload or write is authorized.",
                "AM2 SD: a host-complete legacy bundle exists, but the current "
                "substituted payload is not signature-trusted and the exact "
                "pre-userspace chain is not proven write-safe. Operator boot "
                "and persistent install are not authorized.",
                "The exact vendor mini-loader payload codec/RSA-bypass path is also implemented; its generated DCENT ramdisk image remains cold-boot-unwitnessed.",
                "Public HTTPS publication + dual-target witnessed capstone still open.",
            ),
            next_steps=(
                "PROVEN host-side: mining lab evidence; signed XIL3 sysupgrade "
                "offline; restore-verified ladder; CE-026 offline nandsim; "
                "host-complete legacy AM2 SD bundle under releases/am2-sd/",
                "Operator: formal KEY-CEREMONY closeout; AM2 SD cold-boot "
                "witness; live Toolbox install on clean unit per "
                "internal development notes "
                "HTTPS publish + dual capstone.",
            ),
            verdict="lab-gated",
            public_install_state="self-update-lab-gated-vendor-first-install-evidence-gap-sd-artifact-only",
            install_path_class="DCENT_OS self-update lab-gated; vendor first install evidence-gap; SD artifact generation only (signature trust and pre-init safety blocked)",
            sd_boot_class="Artifact generation only; operator boot unauthorized",
            toolbox_install_class="DCENT_OS self-update guarded; vendor first install unavailable until capsule closure",
        ),
        _xilinx_recovery_only_row(
            model="Antminer S19j",
            board_target="am2-xil-s19j",
            exact_recovery_profile="am2-xil-s19j",
        ),
        _xilinx_recovery_only_row(
            model="Antminer S19 XP",
            board_target="am2-xil-s19xp",
            exact_recovery_profile="am2-xil-s19xp",
        ),
        _xilinx_recovery_only_row(
            model="Antminer T19",
            board_target="am2-xil-t19",
            exact_recovery_profile="am2-xil-t19",
        ),
        _cv1835_variant_evidence_row(
            model="Antminer T19",
            board_target="cv1835-t19",
            exact_held_components=False,
        ),
        _am3_bb_vendor_evidence_row(
            model="Antminer S19 88T",
            board_target="am3-bb-s19-88",
            archive=(
                "research/firmware-archive/vnish-farm-2026-05-01/"
                "antminer/v1.2.6-rc5/s19-88/"
                "vnishfarm-s19-88-bb-sd-v1.2.6-rc5-install.tar.gz"
            ),
            image_sha256=("35aaabd2238b3ed0be8f42eba67afdf50a0959bf9d14b55afeb2a05a15cf9cfc"),
            boot_bin_sha256=("e61ac8ddaa2e5a8e21a665405053eecdc9f0300b437e20ce1ade6441c1d52208"),
            stock_recovery_held=False,
        ),
        _am3_bb_vendor_evidence_row(
            model="Antminer S19j",
            board_target="am3-bb-s19j",
            archive=(
                "research/firmware-archive/vnish-farm-2026-05-01/"
                "antminer/v1.2.6-rc5/s19j/"
                "vnishfarm-s19j-bb-sd-v1.2.6-rc5-install.tar.gz"
            ),
            image_sha256=("f5096d60e2a42848272f83c0faea7ea78680f226b2f864edcf5f7a74cc561e72"),
            boot_bin_sha256=("afc5c411d53d99fbf7006e65068ab3b8bd81b781e961924f1dc7fc77c1d429eb"),
            stock_recovery_held=True,
        ),
        FlashReadinessRow(
            model="Antminer S19j Pro",
            control_board="AM335x BeagleBone BB",
            board_family="am3-bb",
            board_target="am3-bb-s19jpro",
            toolbox_state="sd-first-experimental-lab-only",
            toolbox_routes=_routes(
                "stock-am3-bb-sd_first_boot",
                "luxos-am3-bb-uninstall-then-stock-sd_first_boot",
            ),
            sdcard_state="experimental-builder-ready-cold-boot-pending",
            sdcard_commands=(
                "dcent sdcard am3-bb-validate dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar",
                "dcent sdcard install --board-target am3-bb-s19jpro --payload dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar --dry-run",
                "dcent sdcard install --board-target am3-bb-s19jpro --payload dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar --accept-lab-only-external-media",
                "dcent sdcard install --board-target am3-bb-s19jpro --payload dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar --accept-lab-only-external-media --device <sd-device>",
                "dcent package am3-bb-evidence am3-bb-s19jpro --corpus-root <dcent-projects-root> --json",
                "dcent package am3-bb-evidence am3-bb-s19jpro --corpus-root <dcent-projects-root> --vendor-image-output <new-vendor.img> --accept-vendor-artifact --json",
            ),
            artifacts=(
                "dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar",
                # PROVEN VNish-bootbin SD image (build_am3_bb_sd_vnish_bootbin_image.sh).
                # NOT the resident-uboot.img — that chain boot-looped lab unit (W24-SD-1).
                "dcentos/buildroot/output/images/sd_card_am3_bb_s19jpro/dcentos-am3-bb-s19jpro-vnish-bootbin.img",
                "research/firmware-archive/vnish-farm-2026-05-01/antminer/v1.2.6-rc5/s19jpro/vnishfarm-s19jpro-bb-sd-v1.2.6-rc5-install.tar.gz",
            ),
            blockers=(
                "The exact pinned VNish blob statically patches RSAVerify to success, but this image has not cold-booted on hardware.",
                "The closed third-party boot blob remains unaudited, so the route is explicitly lab-only.",
                "The held rc5 vendor image is separate evidence with boot.bin 3c393f31...; the DCENT builder pins v1.2.6 boot.bin 394bd527..., so neither artifact may substitute for the other.",
                "NAND install remains blocked until SD recovery, full NAND backup, and restore-to-stock are proven.",
            ),
            next_steps=(
                "Write the exact image through the guarded Toolbox route and capture the first UART cold-boot transcript.",
                "After SD boots, prove SSH, MCP/dashboard, S99verify, thermal safe-state, and accepted shares before any NAND plan.",
            ),
            verdict="experimental-cold-boot-witness-pending",
            route_kind="external-removable-media",
            dcent_route_kind="external-removable-media",
            evidence_route_kind="vendor-host-artifact",
            proof_ceiling=(
                "Distinct routes: the DCENT S19j Pro external-media image is Experimental "
                "and cold-boot pending; the exact rc5 vendor image is host evidence only. "
                "Neither grants persistent NAND installation."
            ),
            evidence_route_host_file_materialization_available=True,
            install_route_available=True,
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
            artifacts=(
                "dcentos/output/dcentos-sysupgrade-am3-s19jpro-aml.tar",
                "dcentos/output/dcentos-amlogic-s19jpro-aml.bin",
            ),
            blockers=(
                "STRUCTURAL: Amlogic BootROM SDC-burn is AES-signed by per-SoC OTP — an SD-card install rail is impossible for this control board, not merely unimplemented.",
                "Stock AMLCtrl secure/encrypted boot is not a normal in-place DCENT_OS flash path.",
                "Amlogic S19j Pro work requires root SSH, exact restore-verified backup, package-family match, and physical recovery plan.",
            ),
            next_steps=(
                "Run dcent amlogic-route --template, then supply exact observed PCB/SoC/source/epoch/package/geometry evidence before guarded rootfs-window lab work.",
                "Prefer board replacement as the salvage route when stock AMLCtrl cannot be safely restored.",
            ),
            verdict="lab-only",
        ),
        FlashReadinessRow(
            model="Antminer S19j Pro",
            control_board="Cvitek CV1835",
            board_family="cv1835",
            board_target="cv1835-s19jpro",
            toolbox_state="candidate-plus-external-janitor-experimental",
            toolbox_routes=(),
            sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
            sdcard_commands=(),
            artifacts=(
                "dcentos-offline-analysis-cv1835-s19jpro.tar",
                "operator-built cv1835-s19jpro runtime candidate bundle",
            ),
            blockers=(
                "STRUCTURAL: Cvitek CV1835 BootROM is eMMC-first by design — no SD-card install rail exists or can exist. eMMC/runtime recovery is the only path; this is distinct from the (separate) bench-unit gap below.",
                "dcent cv1835-runtime can prepare, plan, stage, and roll back verified candidate bytes only on the exact already-open S19j Pro/AnthillOS 1.2.6 tuple.",
                "dcent cv1835-runtime reinject can run one explicit, hash-pinned vendor-overlay helper and verify the exact postcondition after a pinned reconnect; it is not an automatic local hook.",
                "The one-shot helper may start the vendor miner but never starts the staged DCENT candidate, installs a local boot hook, or writes raw boot/storage.",
                "Persistent eMMC update and stock recovery are NOT_IMPLEMENTED in the generated enablement policy.",
            ),
            next_steps=(
                "Run dcent cv1835-runtime prepare and plan first; stage/rollback default to no contact and require every explicit target-bound authorization gate.",
                "Run dcent cv1835-runtime reinject without --execute for the no-contact external-janitor plan and exact confirmation token.",
                "Hardware-witness candidate staging, rollback, one real power-cycle reinjection, safe DCENT runtime start, recovery, and mining before broadening the tuple or proof claim.",
            ),
            verdict="experimental-candidate-and-vendor-reinjection",
            public_install_state="candidate-plus-external-janitor-experimental",
            install_path_class="Experimental candidate + one-shot vendor reinjection; not an OS install",
            sd_boot_class="Structurally not applicable",
            toolbox_install_class="Candidate staging/rollback + vendor reinjection; no DCENT start or local boot hook",
        ),
        _amlogic_package_readiness_row(
            model="Antminer S19 XP",
            board_target="amlogic-s19xp",
            package_target="am3-s19xp",
            route_ids=("stock-amlogic-s19xp-evidence-gap",),
            install_authorized=False,
        ),
        _amlogic_package_readiness_row(
            model="Antminer S19j XP",
            board_target="amlogic-s19jxp",
            package_target="am3-s19jxp",
            route_ids=("stock-amlogic-s19jxp-evidence-gap",),
            install_authorized=False,
        ),
        _amlogic_package_readiness_row(
            model="Antminer S19j Pro+",
            board_target="amlogic-s19jproplus",
            package_target="am3-s19jproplus",
            route_ids=("amlogic-s19jproplus-stock-rootfs_window_lab",),
            install_authorized=True,
            native_image="dcentos-amlogic-s19jproplus.bin",
        ),
        _cv1835_variant_evidence_row(
            model="Antminer S19 XP",
            board_target="cv1835-s19xp",
            exact_held_components=True,
        ),
        FlashReadinessRow(
            model="Antminer S19k Pro",
            control_board="Amlogic A113D / AMLCtrl",
            board_family="amlogic",
            board_target="amlogic-s19k",
            toolbox_state="runtime-only-persistent-evidence-gap",
            toolbox_routes=_routes(
                "braiinsos-amlogic-s19k-runtime",
                "amlogic-s19k-stock-rootfs_window_lab",
            ),
            sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
            sdcard_commands=(),
            artifacts=("dcentos/output/dcentos-sysupgrade-am3-s19kpro.tar",),
            blockers=(
                "DCENT_OS custom SD install is unavailable because Amlogic SDC-burn requires vendor-encrypted boot media. The held exact S19k factory-SD package is stock full-erase recovery evidence only; it is not a DCENT_OS install rail and its live choreography is unproven.",
                "Lab tryable beta — not customer install / not stock. customer_writable=false; flash_allowed=false on Track1 and customer Track2.",
                "The live S19k Pro lane is AML/BM1366 NoPic (NOT S21 BM1368). Persistent flash is denied/not implemented.",
                "Stock Track2 is planner/evidence-only with no bound install method and is NOT customer stock_go.",
                "No supported DCENT_OS SD-card image path exists for stock AMLCtrl S19k Pro.",
            ),
            next_steps=(
                "Track1 (braiins-ssh-tmp → braiinsos-amlogic-s19k-runtime): tryable_beta host-helper "
                "scripts/dcentrald_s19k_tmp_deploy.sh — host-key SSH, scp -O, armhf /tmp; never password dry-run ready.",
                "Track2 (stock-bitmain-first-install → amlogic-s19k-stock-rootfs_window_lab): evidence-only; no writer is bound.",
                "Track1 identity is a fresh live v2 tuple; TOML/package identity cannot replace it and /etc is not rewritten.",
                "Do not promote the am3-s19k artifact to persistent flash without cold-boot and rollback proof.",
            ),
            verdict="lab-only",
            public_install_state="lab-only-not-customer-ready",
            customer_writable=False,
            flash_allowed=False,
            route_status="tryable_beta",  # Lead GO 2026-08-12; Track2 overlays planner
            mining_claimed=False,
            track_labels=(
                "Track1 Braiins SSH tmp = tryable_beta (lab tryable beta — not customer install / not stock)",
                "Track2 Stock Bitmain first-install = planner (never stock_go)",
            ),
            route_aliases=(
                "braiins-ssh-tmp→braiinsos-amlogic-s19k-runtime",
                "stock-bitmain-first-install→amlogic-s19k-stock-rootfs_window_lab",
            ),
        ),
        _cv1835_variant_evidence_row(
            model="Antminer S19k Pro",
            board_target="cv1835-s19kpro",
            exact_held_components=True,
        ),
        FlashReadinessRow(
            model="Antminer S21",
            control_board="Amlogic A113D",
            board_family="amlogic",
            board_target="amlogic-s21",
            toolbox_state="runtime-or-rootfs-window-lab",
            toolbox_routes=_routes(
                "braiinsos-amlogic-s21-runtime",
                "amlogic-s21-stock-rootfs_window_lab",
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
        _amlogic_package_readiness_row(
            model="Antminer S21 Pro",
            board_target="amlogic-s21pro",
            package_target="am3-s21pro",
            route_ids=(
                "braiinsos-amlogic-s21pro-runtime",
                "amlogic-s21pro-stock-rootfs_window_lab",
                "vnish-amlogic-s21pro-evidence-gap",
                "stock-amlogic-s21pro-evidence-gap",
            ),
            install_authorized=True,
            native_image="dcentos-amlogic-s21pro.bin",
        ),
        _amlogic_package_readiness_row(
            model="Antminer S21 XP",
            board_target="amlogic-s21xp",
            package_target="am3-s21xp",
            route_ids=(
                "braiinsos-amlogic-s21xp-evidence-gap",
                "vnish-amlogic-s21xp-evidence-gap",
                "stock-amlogic-s21xp-evidence-gap",
            ),
            install_authorized=False,
        ),
        _amlogic_package_readiness_row(
            model="Antminer T21",
            board_target="amlogic-t21",
            package_target="am3-t21",
            route_ids=("amlogic-t21-stock-evidence-gap",),
            install_authorized=False,
        ),
        _xilinx_recovery_only_row(
            model="Antminer T21",
            board_target="t21-xil",
            exact_recovery_profile="am2-xil-t21",
        ),
        _cv1835_variant_evidence_row(
            model="Antminer T21",
            board_target="cv1835-t21",
            exact_held_components=True,
        ),
        _cv1835_variant_evidence_row(
            model="Antminer S21",
            board_target="cv1835-s21",
            exact_held_components=False,
        ),
        _xilinx_recovery_only_row(
            model="Antminer S21 Hydro",
            board_target="s21-hydro-xil",
            exact_recovery_profile="am2-xil-s21-hydro",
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
            toolbox_state="host-evidence-analyzer-only-policy-denied",
            # 2026-08-02: `bcb100-s19jpro-passthrough-lab` is DEREGISTERED.
            # DCENT_OS now carries a registered all-`Denied` `bcb100-s19jpro`
            # `BoardDesc` row (`install_authorization=denied`,
            # `artifact_kind=none`), so `installer.iter_install_support_facts`
            # correctly refuses to publish an install lane for this target and
            # the route id no longer resolves.  This row stays as the honest
            # operator-facing signpost — the board is known, and it is not
            # installable — but it must not name a route that does not exist:
            # `_routes()` is a fail-closed cross-registry consistency check and
            # was raising `RuntimeError` on this reference.  Do NOT re-add the
            # route id to silence that guard; re-add it only if DCENT_OS
            # promotes the `BoardDesc` row off `Denied`.
            toolbox_routes=(),
            sdcard_state="boot-selection-evidenced-executable-chain-missing",
            sdcard_commands=(
                "dcent package bcb100-evidence --corpus-root <dcent-projects-root> --json",
            ),
            artifacts=(),
            blockers=(
                "DCENT_OS registers bcb100-s19jpro with install_authorization=denied and artifact_kind=none, so no toolbox install route is published for this target.",
                "Held BCB100 hardware sources prove STM32MP157CAB3, 4 GB eMMC, eMMC default boot, insert-SD-and-reset selection, and UART4/BOOT/card-detect/SDMMC nets.",
                "Held BOS sources name all six SD/eMMC outputs and document the manual FSBL-to-both-boot-partitions, FIP-to-user-area, and rootfs-to-GP0 write topology.",
                "The required openwrt, bos-packages, Linux, U-Boot, TF-A, and asset repositories and bootable image bytes are absent, so the generated layout, DDR setup, device trees, rollback-safe field transaction, and operational recovery remain unproven.",
                "The documented manufacturing flow includes OTP and one-time eMMC provisioning and is evidence only, never a field-install command.",
            ),
            next_steps=(
                "Run dcent package bcb100-evidence --corpus-root <dcent-projects-root> to verify the held open-hardware/build-selector corpus and exact missing inputs without device contact.",
                "Recover the exact pinned sibling repositories and executable boot/layout contract, then implement a host-only artifact before any raw-media authority.",
                "Acquire a physical BCB100 only for later SD boot, UART, eMMC recovery, PSU/PIC, rollback, and mining maturity witnesses.",
            ),
            verdict="blocked",
            public_install_state="evidence-analyzer-only-policy-denied",
            install_path_class="Hardware/build/output/write-topology evidence only; executable boot chain missing",
            sd_boot_class="Not implemented: bootable bytes and exact BSP inputs missing",
            toolbox_install_class="No install authority",
        ),
    )
    held_rows = tuple(
        _xilinx_recovery_only_row(
            model=profile.model,
            board_target=profile.board_target,
            exact_recovery_profile=profile.board_target,
            materializable=True,
        )
        if profile.board_target in AM2_XILINX_RECOVERY_PROFILES
        else _xilinx_held_media_evidence_row(profile)
        for profile in held_xilinx_media_profiles()
    )
    return rows + held_rows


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
