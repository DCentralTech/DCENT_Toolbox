# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Operator-facing DCENT_OS flash readiness summary.

This module deliberately sits above the raw install support facts. The support
matrix answers "which planner routes exist"; this readiness view answers the
bench question operators keep asking: "can I flash this miner with
DCENT_Toolbox, with an SD card image, both, or neither?"
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from shlex import quote
from typing import Iterable, Optional, TypedDict

from dcent_toolbox.core.am2_xilinx_recovery import AM2_XILINX_RECOVERY_PROFILES
from dcent_toolbox.core.am2_xilinx_held_media_census import (
    S19_PRO_HYDRO_120_ARCHIVE_TARGET,
    S19_PRO_HYDRO_120_TARGET,
    XilinxHeldMediaProfile,
    held_xilinx_media_profiles,
)
from dcent_toolbox.core.am3_bb_install_evidence import _profile as _bb_evidence_profile
from dcent_toolbox.core.am3_bb_merged_stock_boot_inputs import (
    PROFILES as BB_MERGED_STOCK_BOOT_INPUT_PROFILES,
    S19_CLASSIC as BB_S19_CLASSIC,
    S19_NOPIC_STOCK_MODELS as BB_S19_NOPIC_STOCK_MODELS,
    S19J_PRO_A as BB_S19J_PRO_A,
    S19J_PRO_PIC as BB_S19J_PRO_PIC,
    S19_PRO as BB_S19_PRO,
    SOURCE_BY_TARGET as BB_MERGED_STOCK_BOOT_INPUT_SOURCES,
    STOCK_TOPOLOGIES as BB_MERGED_STOCK_TOPOLOGIES,
    SUPPORTED_TARGETS as BB_MERGED_STOCK_BOOT_INPUT_TARGETS,
)
from dcent_toolbox.core.am3_bb_reference_model import PROFILES as BB_REFERENCE_MODELS
from dcent_toolbox.core.am3_bb_reference_model import S19J_PRO_NOPIC_TARGET as BB_S19J_PRO_NOPIC_TARGET
from dcent_toolbox.core.am3_bb_stock_boot_inputs import (
    S19J_HASHBOARD as BB_S19J_HASHBOARD,
    S19J_TARGET as BB_S19J_STOCK_TARGET,
    SUPPORTED_TARGETS as BB_ZIP_STOCK_BOOT_INPUT_TARGETS,
)
from dcent_toolbox.core import amlogic_s19_stock_boot_inputs, cv1835_stock_boot_inputs, t21_stock_topology
from dcent_toolbox.core import s19j_xp_zynq_reference as s19j_xp_reference
from dcent_toolbox.core import s19kpro_dashed_reference as s19k_reference
from dcent_toolbox.core import t21_hashboard_reference as t21_reference
from dcent_toolbox.core.cv1835_bcb100_variant_evidence import S19_SERIES_RUNTIME_PROFILES
from dcent_toolbox.core.epic_umc_sd_recovery import source_autoboot_models
from dcent_toolbox.core.s19kpro_zynq_reference import PROFILES as S19K_ZYNQ_REFERENCES, ReferenceProfile
from dcent_toolbox.core.cv1835_model_lineage import (
    LINEAGE as CVITEK_MODEL_LINEAGE,
    S19J_XP_DASHED_HASHBOARD, S19J_XP_DASHED_TARGET,
    U3_STOCK_FILENAME, U3_TARGET as CVITEK_U3_TARGET,
)
from dcent_toolbox.core.cv1835_stock_boot_inputs import (
    NOPIC_ORIGINAL_PSU as CV_NOPIC_ORIGINAL_PSU,
    NOPIC_STOCK_INPUTS as CV_NOPIC_STOCK_INPUTS,
    S19_FAMILY as CV_S19_FAMILY,
    S19_FAMILY_SOURCE,
    S19_PRO as CV_S19_PRO,
    S19_PRO_SOURCE,
    S19J_PRO as CV_S19J_PRO,
    S19J_PRO_A as CV_S19J_PRO_A,
    S19J_PRO_A_SOURCE,
    S19J_PRO_PLUS as CV_S19J_PRO_PLUS,
    S19J_PRO_PLUS_SOURCE,
    S19J_PRO_SOURCE,
    S19J_XP as CV_S19J_XP,
    S19J_XP_SOURCE,
    S19_XP_HYDRO as CV_S19_XP_HYDRO,
    S19_XP_HYDRO_SOURCES,
    S21_PLUS_HYDRO as CV_S21_PLUS_HYDRO,
)
from dcent_toolbox.core.dcentos_install_matrix import policy_for
from dcent_toolbox.core.installer import iter_install_support_facts
from dcent_toolbox.core.native_sd_release_names import BM1397_NATIVE_SD_MODEL_DIGESTS
from dcent_toolbox.core.s19xpplus_fit_media import CVITEK as XP_PLUS_CVITEK, XILINX as XP_PLUS_XILINX
from dcent_toolbox.core.s21_additional_stock import S21_PLUS_PROFILE, S21_XP_IMM_PROFILE
from dcent_toolbox.core.s21_imm_stock import (
    RELEASE_FILENAMES as S21_IMM_RELEASE_FILENAMES,
    TARGET as S21_IMM_TARGET,
)
from dcent_toolbox.core.s21_plus_plus_stock import (
    RELEASE_FILENAMES as S21_PLUS_PLUS_RELEASE_FILENAMES,
    TARGET as S21_PLUS_PLUS_TARGET,
)
from dcent_toolbox.core.s21_pro_plus_stock_preview import (
    RELEASE_FILENAMES as S21_PRO_PLUS_RELEASE_FILENAMES,
    TARGET as S21_PRO_PLUS_TARGET,
)
from dcent_toolbox.core.s23_hydro_model_media import (
    S19J_PRO_NOPIC_MODELS as S19J_PRO_NOPIC_AMLOGIC_MEDIA, S19J_PRO_NOPIC_STOCK_TARGET,
    S19J_PRO_PLUS_NOPIC as S19J_PRO_PLUS_NOPIC_AMLOGIC_MEDIA,
    S21_PLUS_PLUS as S21_PLUS_PLUS_MEDIA, S21_PRO_PLUS as S21_PRO_PLUS_MEDIA, T21 as T21_AMLOGIC_MEDIA,
)
from dcent_toolbox.core.zynq_stock_boot_inputs import (
    S19A as ZYNQ_S19A,
    S19A_PRO as ZYNQ_S19A_PRO,
    S19A_PRO_SOURCE as ZYNQ_S19A_PRO_SOURCE,
    S19A_SOURCE as ZYNQ_S19A_SOURCE,
    S19J as ZYNQ_S19J,
    S19J_PRO_PLUS as ZYNQ_S19J_PRO_PLUS,
    S19J_PRO_PLUS_SOURCE as ZYNQ_S19J_PRO_PLUS_SOURCE,
    S19J_PRO_PIC as ZYNQ_S19J_PRO_PIC,
    S19J_PRO_PIC_SOURCE as ZYNQ_S19J_PRO_PIC_SOURCE,
    S19J_XP as ZYNQ_S19J_XP,
    S19J_SOURCE as ZYNQ_S19J_SOURCE,
    S19J_XP_SOURCE_FILENAMES,
    S19_XP as ZYNQ_S19_XP,
    S19_XP_SOURCE as ZYNQ_S19_XP_SOURCE,
    S19_88_NOPIC,
    S19_126_NOPIC,
    S19J_PRO_NOPIC,
    S19J_PRO_PLUS_NOPIC,
    S19K_PRO_BHB56902,
    S19_NOPIC_STOCK_INPUTS,
    S21E_HYDRO,
    T21 as ZYNQ_T21,
    T21_SOURCE,
    S21_PLUS_HYDRO_HV,
    S21_XP_HYDRO_HV,
    stock_hashboard_selectors as _hydro_stock_hashboard_selectors,
)

_S21_HYDRO_HV = {stock.target: stock for stock in (S21_PLUS_HYDRO_HV, S21_XP_HYDRO_HV)}
_S19_NOPIC = {stock.target: stock for stock in S19_NOPIC_STOCK_INPUTS}
_S19_NOPIC_SOURCES = {
    S19_88_NOPIC.target: ("Antminer S19J88NoPic", "Antminer-S19-merge-release-20221227070716.bmu"),
    S19_126_NOPIC.target: ("Antminer S19J126NoPic", "Antminer-S19-merge-release-20221227070716.bmu"),
    S19J_PRO_NOPIC.target: ("Antminer S19j Pro NoPIC", "Antminer-S19j-Pro-merge-release-20221226125147.bmu"),
    S19J_PRO_PLUS_NOPIC.target: ("Antminer S19j Pro Plus NoPIC", "Antminer-S19j-Pro+-merge-release-20230628120953.bmu"),
    S19K_PRO_BHB56902.target: ("Antminer S19k Pro NoPIC (BHB56902)", "FR-1.28(251010-S19k Pro).bmu"),
}

# F-7 (Sweep-v3 PR-084): canonical sdcard_state vocabulary.
#
# Historical serialized vocabulary retained for compatibility. It describes
# the current matrix's unavailable custom-card route, not proof that a future
# hardware path is impossible. Gates, commands and authority stay unchanged.
# Exact named AML host input preparation is a separate implemented capability;
# it does not qualify a board, ROM or custom payload.
SDCARD_STATE_STRUCTURAL_NA = "structural-na"
SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED = "board-sd-boot-unqualified"
SDCARD_STATE_NATIVE_MODEL_QUALIFIED = "signed-native-sd-model-qualified"


class _StockBootInputCommands(TypedDict, total=False):
    inspect_command: str
    export_command: str
    verify_command: str
    resume_command: str
    controller_input_target: str
    stock_hashboard_selectors: list[str]


class StockBootInputPreview(_StockBootInputCommands):
    board_target: str
    source_artifacts: list[str]
    plan_command: str
    proof_ceiling: str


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
    model_hashboard_selectors: tuple[str, ...] = ()

    source_inspection_commands: tuple[str, ...] = ()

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
            "source_inspection_commands": list(self.source_inspection_commands),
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
            **({"model_hashboard_selectors": list(self.model_hashboard_selectors)}
               if self.model_hashboard_selectors else {}),
        }


def _routes(*route_ids: str) -> tuple[str, ...]:
    available = {fact.route_id for fact in iter_install_support_facts()}
    missing = tuple(route_id for route_id in route_ids if route_id not in available)
    if missing:
        missing_text = ", ".join(missing)
        raise RuntimeError(f"Flash readiness references unregistered route(s): {missing_text}")
    return tuple(route_ids)


def _esp_readiness_row(model: str, asic: str, board_target: str, proof: str) -> FlashReadinessRow:
    from .esp_rail_risk import FLAG, WARNING, ds_revisions
    revisions = ds_revisions(board_target)
    risk = (f"{WARNING} Affected revisions: {', '.join(revisions)}. Review {FLAG} for an owner-supplied image.",) if revisions else ()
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
            *risk,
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
        f"expected build output: projects/dcentos/output/dcentos-sysupgrade-{package_target}.tar",
    )
    if native_image:
        artifacts += (f"expected extraction output: projects/dcentos/output/{native_image}",)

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
            "Custom DCENT_OS AML SD boot remains unqualified for this controller. "
            "The exact S19k and ten additional named AML source pairs can be prepared as ordinary host files with "
            "dcent recovery amlogic-vendor --vendor-source; no card or board admission follows.",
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


def _s23_amlogic_stock_readiness_row(model: str, target: str, stock_file: str) -> FlashReadinessRow:
    command = (
        f"dcent --json amlogic-route --inspect-source <stock.bmu> --expect-stock-board {target}"
    )
    row = FlashReadinessRow(
        model=model,
        control_board="Amlogic (stock BMU carrier family)",
        board_family="amlogic",
        board_target=target,
        toolbox_state="pinned-stock-bmu-inspection",
        toolbox_routes=(),
        sdcard_state=SDCARD_STATE_STRUCTURAL_NA,
        sdcard_commands=(),
        artifacts=(stock_file,),
        blockers=(
            "The exact stock bytes bind the carrier identity. Device signature trust, storage layout, "
            "recovery and a first-party runtime still need qualification.",
        ),
        next_steps=(f"Check the held stock file without contacting a miner: {command}",),
        verdict="stock-artifact-identity-only",
        install_path_class="Read-only local stock package check",
        sd_boot_class="No qualified SD boot",
        toolbox_install_class="No persistent install authority",
        evidence_route_kind="pinned-stock-bmu-inspection",
        proof_ceiling="stock-artifact-identity-only",
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
    )
    model_media = S23_AMLOGIC_MODELS.get(target)
    if model_media is None:
        return row
    return replace(
        row,
        artifacts=(*row.artifacts, model_media["guide"]),
        blockers=("Resident loader admission, physical boot, storage, hashing and cooling remain unverified.",),
        next_steps=(*row.next_steps, *model_media["commands"], *model_media["boot_bundle_commands"]),
        proof_ceiling=f"{model_media['proof_ceiling']}. Exact stock issuer and payload signatures verified.",
    )


S23_HYDRO_MODEL_TARGET = "amlogic-s23"
U3S23H_MODEL_TARGET = "amlogic-u3s23h"
_S23_HYDRO_MODEL_COMMAND = "dcent sdcard s23-hydro-model"
_S23_MODEL_SIGNER = "--model-dir <signed-model-dir> --model-public-key <independent-model-public.pem>"
_S23_CARD_SIGNER = "--trusted-key <independent-fit-public.pem> --expected-image-sha256 <independent-raw-digest>"
_S23_MODEL_INPUTS = f"{_S23_MODEL_SIGNER} --image <model.img-or-img.gz> {_S23_CARD_SIGNER}"
S23_HYDRO_MODEL_COMMANDS = (
    f"{_S23_HYDRO_MODEL_COMMAND} verify {_S23_MODEL_INPUTS}",
    f"{_S23_HYDRO_MODEL_COMMAND} prepare {_S23_MODEL_INPUTS} --output <new-model.img>",
)
S23_HYDRO_MODEL_PROOF = "Exact FR-1.29 stock identity, required-key QEMU boot and last-good management model restore"
_U3S23H_MODEL_COMMAND = "dcent sdcard u3s23h-model"
U3S23H_MODEL_COMMANDS = (
    f"{_U3S23H_MODEL_COMMAND} verify {_S23_MODEL_INPUTS}",
    f"{_U3S23H_MODEL_COMMAND} prepare {_S23_MODEL_INPUTS} --output <new-model.img>",
)
U3S23H_MODEL_PROOF = "Exact FR-1.38 stock identity, required-key QEMU boot and last-good management model restore"


def _amlogic_bundle_transfer_commands(command: str, target: str) -> tuple[str, str]:
    source = f"--board-target {target} --bundle <verified-source-dir> {_S23_MODEL_SIGNER} {_S23_CARD_SIGNER}"
    return (f"{command} copy {source} --output <new-bundle-dir>",
            f"{command} resume {source} --output <partial-bundle-dir>")


def _s23_model_boot_bundle_commands(target: str) -> tuple[str, ...]:
    command = "dcent sdcard s23-amlogic-boot-bundle"
    selector = f"--board-target {target}"
    return (
        f"{command} prepare {selector} --boot-assets <producer-media-dir> {_S23_MODEL_INPUTS} --output <new-bundle-dir>",
        f"{command} verify {selector} --bundle <bundle-dir> {_S23_MODEL_SIGNER} {_S23_CARD_SIGNER}",
        *_amlogic_bundle_transfer_commands(command, target),
    )


S23_AMLOGIC_MODELS = {
    S23_HYDRO_MODEL_TARGET: {
        "advisor_key": "signed_s23_hydro_model", "commands": S23_HYDRO_MODEL_COMMANDS,
        "boot_bundle_commands": _s23_model_boot_bundle_commands(S23_HYDRO_MODEL_TARGET),
        "proof_ceiling": S23_HYDRO_MODEL_PROOF,
        "guide": "internal development notes",
    },
    U3S23H_MODEL_TARGET: {
        "advisor_key": "signed_u3s23h_model", "commands": U3S23H_MODEL_COMMANDS,
        "boot_bundle_commands": _s23_model_boot_bundle_commands(U3S23H_MODEL_TARGET),
        "proof_ceiling": U3S23H_MODEL_PROOF,
        "guide": "internal development notes",
    },
}


DATED_AMLOGIC_STOCK_RECOVERY_TARGETS = {
    S21_PRO_PLUS_TARGET: S21_PRO_PLUS_RELEASE_FILENAMES,
    S21_PLUS_PLUS_TARGET: S21_PLUS_PLUS_RELEASE_FILENAMES,
    S21_IMM_TARGET: S21_IMM_RELEASE_FILENAMES,
    S21_PLUS_PROFILE.target: {S21_PLUS_PROFILE.release: S21_PLUS_PROFILE.release_filename},
    S21_XP_IMM_PROFILE.target: {S21_XP_IMM_PROFILE.release: S21_XP_IMM_PROFILE.release_filename},
}


def _amlogic_fit_model_preview(profile) -> dict:
    options = (f"--board-target {profile.target} {_S23_MODEL_SIGNER} "
               f"--image <signed-model.img-or-img.gz> {_S23_CARD_SIGNER}")
    model_options = options
    if profile in S19J_PRO_NOPIC_AMLOGIC_MEDIA:
        model_options += f" --stock-evidence <controller.json> --stock-bmu {profile.stock['name']}"
    command = f"dcent sdcard {profile.slug}-model"
    bundle = "dcent sdcard amlogic-model-boot-bundle"
    return {
        "advisor_key": f"signed_{profile.slug.replace('-', '_')}_model",
        "commands": (f"{command} verify {model_options}", f"{command} prepare {model_options} --output <new-model.img>"),
        "boot_bundle_commands": (
            f"{bundle} prepare {options} --boot-assets <producer-media-dir> --output <new-bundle-dir>",
            f"{bundle} verify --board-target {profile.target} --bundle <bundle-dir> {_S23_MODEL_SIGNER} {_S23_CARD_SIGNER}",
            *_amlogic_bundle_transfer_commands(bundle, profile.target),
        ),
        "proof_ceiling": f"Required-key FIT and isolated management model bound to {profile.title} {profile.release}",
    }


S21_AMLOGIC_FIT_MODELS = {profile.target: _amlogic_fit_model_preview(profile)
                          for profile in (S21_PLUS_PLUS_MEDIA, S21_PRO_PLUS_MEDIA)}
AMLOGIC_FIT_MODELS = {
    **S23_AMLOGIC_MODELS, **S21_AMLOGIC_FIT_MODELS,
    **{profile.target: _amlogic_fit_model_preview(profile)
       for profile in (T21_AMLOGIC_MEDIA, S19J_PRO_PLUS_NOPIC_AMLOGIC_MEDIA, *S19J_PRO_NOPIC_AMLOGIC_MEDIA)},
}
_IMMERSION_MODEL_COMMAND = "python3 projects/dcentos/scripts/build_s21_immersion_management_model.py verify"
_IMMERSION_MODEL_INPUTS = "--output <owned-model-directory> --public-key <independently-selected-test-public.pem>"
S21_MANAGEMENT_MODEL_VERIFIERS = {
    S21_IMM_TARGET: f"{_IMMERSION_MODEL_COMMAND} {_IMMERSION_MODEL_INPUTS}",
    S21_XP_IMM_PROFILE.target: (
        f"{_IMMERSION_MODEL_COMMAND} --board {S21_XP_IMM_PROFILE.target} {_IMMERSION_MODEL_INPUTS}"
    ),
    S21_PLUS_PROFILE.target: (
        f"{_IMMERSION_MODEL_COMMAND} --board {S21_PLUS_PROFILE.target} {_IMMERSION_MODEL_INPUTS}"
    ),
}
S19_XP_PLUS_MANAGEMENT_TARGET = "am3-s19xp-plus"
S19_88_MANAGEMENT_TARGET = "am3-s19-88"
S19_126_MANAGEMENT_TARGET = "am3-s19-126"
S19J_PLUS_MANAGEMENT_TARGET = "am3-s19jplus"
S19_PRO_AMLOGIC_MANAGEMENT_TARGET = "am3-s19pro-aml"
S19_CLASSIC_MANAGEMENT_TARGET = "am3-s19-classic"
S19_AMLOGIC_MANAGEMENT_MODELS = {
    target: {
        "verify_command": f"{_IMMERSION_MODEL_COMMAND} --board {target} {_IMMERSION_MODEL_INPUTS}",
        "proof_ceiling": "signed management CPU model",
    }
    for target in (
        S19_XP_PLUS_MANAGEMENT_TARGET, S19_88_MANAGEMENT_TARGET, S19_126_MANAGEMENT_TARGET,
        S19J_PLUS_MANAGEMENT_TARGET, S19_PRO_AMLOGIC_MANAGEMENT_TARGET,
    )
}
_S19_CLASSIC_MODEL_INPUTS = (
    f"--board-target {S19_CLASSIC_MANAGEMENT_TARGET} --model-dir <signed-model-directory> "
    "--model-public-key <management-public.pem> --image <signed-model.img-or-img.gz> "
    "--trusted-key <fit-public.pem> --expected-image-sha256 <independently-retained-raw-digest>"
)
S19_AMLOGIC_MANAGEMENT_MODELS[S19_CLASSIC_MANAGEMENT_TARGET] = {
    "verify_command": f"dcent sdcard s19-nbs1902-model verify {_S19_CLASSIC_MODEL_INPUTS}",
    "prepare_command": f"dcent sdcard s19-nbs1902-model prepare {_S19_CLASSIC_MODEL_INPUTS} --output <new-model.img>",
    "proof_ceiling": "required-key signed NBS1902 Amlogic management model and ordinary-file SD preparation",
}
for _profile in S19J_PRO_NOPIC_AMLOGIC_MEDIA:
    _preview = AMLOGIC_FIT_MODELS[_profile.target]
    S19_AMLOGIC_MANAGEMENT_MODELS[_profile.target] = {
        "verify_command": _preview["commands"][0], "prepare_command": _preview["commands"][1],
        "proof_ceiling": _preview["proof_ceiling"],
    }


def dated_amlogic_stock_recovery_previews(target: str) -> tuple[dict[str, str], ...]:
    releases = []
    for date, filename in DATED_AMLOGIC_STOCK_RECOVERY_TARGETS[target].items():
        folder = f"./{target}-stock-recovery-{date}"
        selector = f"--expect-stock-board {target} --expect-stock-release {date}"
        prepare = f"dcent amlogic-route --prepare-stock-recovery {quote(filename)} {selector} --output {folder}"
        releases.append({
            "release": date,
            "source_artifact": filename,
            "plan_command": f"{prepare} --dry-run",
            "prepare_command": prepare,
            "resume_plan_command": f"{prepare} --resume-stock-recovery --dry-run",
            "verify_command": f"dcent amlogic-route --verify-stock-recovery {folder} {selector}",
        })
    return tuple(releases)


def _dated_amlogic_stock_readiness_row(model: str, target: str) -> FlashReadinessRow:
    releases = dated_amlogic_stock_recovery_previews(target)
    fit = S21_AMLOGIC_FIT_MODELS.get(target)
    model_commands = (*fit["commands"], *fit["boot_bundle_commands"]) if fit else ()
    return replace(
        _s23_amlogic_stock_readiness_row(model, target, releases[0]["source_artifact"]),
        toolbox_state="pinned-stock-recovery-bmu-staging",
        artifacts=tuple(release["source_artifact"] for release in releases),
        blockers=(
            "The recovery kit holds the exact stock web-upgrade operand and a readback receipt. "
            "Resident loader acceptance and physical rollback remain unverified.",
        ),
        next_steps=(*(
            release[key]
            for release in releases
            for key in ("plan_command", "prepare_command", "resume_plan_command", "verify_command")
        ), *model_commands),
        verdict="stock-recovery-bmu-host-custody",
        install_path_class="Release-pinned local stock recovery kit",
        evidence_route_kind="pinned-stock-recovery-bmu-staging",
        proof_ceiling=("Independently rooted ordinary-file stock recovery BMU custody"
                       + (f". {fit['proof_ceiling']}" if fit else "")),
        evidence_route_host_file_materialization_available=True,
    )


def _s21_management_readiness_row(model: str, target: str, note: str) -> FlashReadinessRow:
    row = _dated_amlogic_stock_readiness_row(model, target)
    return replace(
        row,
        artifacts=(*row.artifacts, f"docs/dev/2026-11-19-firmware-integration/{note}.md"),
        next_steps=(*row.next_steps, S21_MANAGEMENT_MODEL_VERIFIERS[target]),
        proof_ceiling="ordinary-file stock recovery BMU custody and signed management CPU model",
    )


def _s19_amlogic_management_readiness_row(model: str, target: str, note: str, blocker: str) -> FlashReadinessRow:
    row = _amlogic_package_readiness_row(
        model=model,
        board_target=target,
        package_target=target,
        install_authorized=False,
    )
    management_model = S19_AMLOGIC_MANAGEMENT_MODELS[target]
    return replace(
        row,
        artifacts=(f"docs/dev/2026-11-19-firmware-integration/{note}.md",),
        blockers=(blocker,),
        next_steps=(management_model["verify_command"],),
        evidence_route_kind="signed-management-cpu-model",
        proof_ceiling=management_model["proof_ceiling"],
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
    )


def _s19_classic_fit_model_readiness() -> FlashReadinessRow:
    target = S19_CLASSIC_MANAGEMENT_TARGET
    model = S19_AMLOGIC_MANAGEMENT_MODELS[target]
    commands = (model["verify_command"], model["prepare_command"])
    row = _s19_amlogic_management_readiness_row(
        "Antminer S19", target, "s19-nbs1902-amlogic-model",
        "The generic Bitmain AML archive leaves exact NBS1902 stock admission and the physical controller revision unverified.",
    )
    return replace(
        row, control_board="Amlogic model / NBS1902", toolbox_state="signed-volatile-management-model",
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED, sdcard_commands=commands, next_steps=commands,
        artifacts=("NBS1902 signed SD image and management bundle", *row.artifacts),
        verdict="volatile-cpu-model-host-file-only", public_install_state="evidence-only-no-dcent-install-authority",
        install_path_class="Signed ordinary-file NBS1902 Amlogic model",
        sd_boot_class="Required-key U-Boot FIT and loopback management in QEMU",
        toolbox_install_class="Authenticated ordinary-file verification and preparation",
        route_kind="host-artifact-only", dcent_route_kind="none",
        evidence_route_host_file_materialization_available=True,
    )


def _bb_stock_input_preview(board_target: str) -> StockBootInputPreview:
    identity = {}
    if board_target in BB_MERGED_STOCK_BOOT_INPUT_TARGETS:
        profile = BB_MERGED_STOCK_BOOT_INPUT_PROFILES[board_target]
        source = BB_MERGED_STOCK_BOOT_INPUT_SOURCES[board_target]
        kind = "--stock-bmu"
        proof = f"Authenticated {profile.subtype} boot inputs from the pinned {profile.release} Bitmain release."
        if witness := profile.nopic_variant:
            identity = {"stock_hashboard_selectors": list(witness.hashboard_ids),
                        "original_psu_from_publisher": witness.original_psu_from_publisher}
        if topology := BB_MERGED_STOCK_TOPOLOGIES.get(board_target):
            identity = {"stock_hashboard_selectors": list(topology.selectors)}
    else:
        archive = _bb_evidence_profile(board_target).stock_archive
        assert archive is not None
        source = PurePosixPath(archive).name
        kind = "--stock-archive"
        proof = "Exact held BBCtrl stock files. The original factory recovery can write NAND on boot."
        if board_target == BB_S19J_STOCK_TARGET:
            identity = {"stock_hashboard_selectors": [BB_S19J_HASHBOARD]}
            proof = "Authenticated S19j BBCtrl stock roles and topology. The original factory recovery can write NAND on boot."
    selector = f"--board-target {board_target} {kind} {quote(source)}"
    output = f"--directory ./{board_target}-stock-boot"
    return {
        "board_target": board_target, "source_artifacts": [source],
        "plan_command": f"dcent sdcard boot-inputs inspect {selector}",
        "export_command": f"dcent sdcard boot-inputs export {selector} {output}",
        "resume_command": f"dcent sdcard boot-inputs resume {selector} {output}",
        "verify_command": f"dcent sdcard boot-inputs verify {selector} {output}",
        "proof_ceiling": proof,
        **identity,
    }


def _amlogic_s19_stock_input_preview(board_target: str) -> StockBootInputPreview:
    if board_target == "amlogic-t21":
        board_target = amlogic_s19_stock_boot_inputs.T21.target
    source = amlogic_s19_stock_boot_inputs.SOURCE_BY_TARGET[board_target]
    alternate = amlogic_s19_stock_boot_inputs.ALTERNATE_SOURCE_BY_TARGET.get(board_target)
    profile = amlogic_s19_stock_boot_inputs.PROFILES[board_target]
    selector = f"--board-target {board_target} --stock-bmu {quote(source)}"
    output = f"--directory ./{board_target}-stock-inputs"
    model_commands = []
    if board_target == S19J_PRO_NOPIC_STOCK_TARGET:
        for exact in S19J_PRO_NOPIC_AMLOGIC_MEDIA:
            fit = AMLOGIC_FIT_MODELS[exact.target]
            model_commands.extend((*fit["commands"], *fit["boot_bundle_commands"]))
    identity = {}
    if profile in amlogic_s19_stock_boot_inputs.SIGNED_HEADER_HASHBOARD_PROFILES:
        identity["stock_hashboard_selectors"] = [profile.selector]
    return {
        "board_target": board_target, "source_artifacts": [source, alternate] if alternate else [source],
        "plan_command": f"dcent sdcard boot-inputs inspect {selector}",
        "export_command": f"dcent sdcard boot-inputs export {selector} {output}",
        "resume_command": f"dcent sdcard boot-inputs resume {selector} {output}",
        "verify_command": f"dcent sdcard boot-inputs verify {selector} {output}",
        "proof_ceiling": f"Rooted {profile.subtype} stock package and signed opaque datafile."
                         " Physical SD boot and resident-loader admission remain unverified.",
        **identity,
        **({"model_commands": model_commands} if model_commands else {}),
    }


def _amlogic_s19_stock_readiness(board_target: str, model: str) -> FlashReadinessRow:
    return FlashReadinessRow(
        model=model, control_board="Amlogic", board_family="amlogic", board_target=board_target,
        toolbox_state="authenticated-amlogic-stock-package", toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED, sdcard_commands=(), artifacts=(),
        blockers=("Physical SD boot and on-device stock-loader admission require exact hardware qualification.",
                  "The signed Amlogic payload requires an OEM-supported interpretation for native boot roles."),
        next_steps=(), verdict="authenticated-stock-package",
        public_install_state="evidence-only-no-dcent-install-authority",
        install_path_class="Authenticated ordinary Amlogic stock package",
        sd_boot_class="Exact physical SD boot unqualified",
        toolbox_install_class="Ordinary-file stock package verification and export",
        route_kind="host-artifact-only", dcent_route_kind="none", evidence_route_kind="authenticated-stock-input-export",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False, customer_writable=False, flash_allowed=False, mining_claimed=False,
    )


def _s19j_pro_nopic_amlogic_model_readiness(profile) -> FlashReadinessRow:
    name = f"Antminer S19j Pro NoPIC ({profile.model_variant})"
    model = AMLOGIC_FIT_MODELS[profile.target]
    commands = (*model["commands"], *model["boot_bundle_commands"])
    return replace(
        _amlogic_s19_stock_readiness(profile.target, name),
        toolbox_state="signed-amlogic-management-model", sdcard_commands=commands, next_steps=commands,
        artifacts=(f"{profile.model_variant} signed ARM64 model and boot bundle",),
        verdict="signed-management-model-host-file-only",
        install_path_class="Signed ordinary-file Amlogic CPU model",
        toolbox_install_class="Required-key FIT verification and preparation",
        evidence_route_kind="signed-amlogic-management-model",
        proof_ceiling=model["proof_ceiling"], model_hashboard_selectors=(profile.model_variant,),
    )


def _with_amlogic_s19_stock_inputs(row: FlashReadinessRow) -> FlashReadinessRow:
    preview = _amlogic_s19_stock_input_preview(row.board_target)
    commands = tuple(preview[key] for key in ("plan_command", "export_command", "resume_command", "verify_command"))
    model = AMLOGIC_FIT_MODELS.get(preview["board_target"])
    model_commands = (*model["commands"], *model["boot_bundle_commands"]) if model else tuple(preview.get("model_commands", ()))
    selectors = row.model_hashboard_selectors
    if row.board_target == S19J_PRO_PLUS_NOPIC_AMLOGIC_MEDIA.target:
        selectors = (S19J_PRO_PLUS_NOPIC_AMLOGIC_MEDIA.model_variant,)
    elif row.board_target == S19J_PRO_NOPIC_STOCK_TARGET:
        selectors = tuple(profile.model_variant for profile in S19J_PRO_NOPIC_AMLOGIC_MEDIA)
    return replace(
        row, artifacts=(*row.artifacts, *preview["source_artifacts"]),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
        sdcard_commands=(*row.sdcard_commands, *commands, *model_commands),
        next_steps=(*row.next_steps, commands[0], *model_commands),
        proof_ceiling=" ".join(filter(None, (
            row.proof_ceiling, preview["proof_ceiling"], model["proof_ceiling"] if model else None,
        ))),
        model_hashboard_selectors=selectors,
        evidence_route_host_file_materialization_available=True,
    )


def _t21_zynq_stock_input_preview() -> StockBootInputPreview:
    target = ZYNQ_T21.target
    source = f"--board-target {target} --stock-bmu {quote(T21_SOURCE)}"
    output = f"--directory ./{target}-stock-inputs"
    model = "dcent sdcard t21-zynq-model"
    package = f"--board-target {target} --package <signed-model-directory> --receipt-sha256 <independent-receipt-sha256>"
    return {
        "board_target": target, "source_artifacts": [T21_SOURCE],
        "plan_command": f"dcent sdcard boot-inputs inspect {source}",
        "export_command": f"dcent sdcard boot-inputs export {source} {output}",
        "resume_command": f"dcent sdcard boot-inputs resume {source} {output}",
        "verify_command": f"dcent sdcard boot-inputs verify {source} {output}",
        "proof_ceiling": ("Rooted FR-1.20 Zynq boot roles, exact stock topology and signed Cortex-A9 development media. "
                          "Physical SD boot and persistent installation remain unqualified."),
        "stock_hashboard_selectors": list(t21_stock_topology.HASHBOARDS),
        "model_commands": [
            f"{model} verify {package}",
            f"{model} prepare {package} --output <new-model-dir>",
            (f"{model} recover --board-target {target} --current-package <current-model-dir> "
             "--current-receipt-sha256 <current-receipt-digest> --replacement-package <replacement-model-dir> "
             "--replacement-receipt-sha256 <replacement-receipt-digest> --used-card <used-model-img> "
             "--output <new-model-dir>"),
        ],
    }


def _with_t21_stock_inputs(row: FlashReadinessRow) -> FlashReadinessRow:
    preview = (_t21_zynq_stock_input_preview() if row.board_target == ZYNQ_T21.target
               else _cv_stock_input_preview(row.board_target, (T21_SOURCE,)))
    commands = tuple(preview[key] for key in ("plan_command", "export_command", "resume_command", "verify_command"))
    model_commands = tuple(preview.get("model_commands", ()))
    return replace(
        row, artifacts=(*row.artifacts, *preview["source_artifacts"]),
        sdcard_commands=(*row.sdcard_commands, *commands, *model_commands),
        next_steps=(*row.next_steps, commands[0], *model_commands),
        proof_ceiling=" ".join(filter(None, (row.proof_ceiling, preview["proof_ceiling"]))),
        evidence_route_host_file_materialization_available=True,
    )


def _t21_reference_preview(target: str) -> StockBootInputPreview:
    zynq = target == t21_reference.ZYNQ_TARGET
    stock = ZYNQ_T21 if zynq else cv1835_stock_boot_inputs.T21
    preview = _t21_zynq_stock_input_preview() if zynq else _cv_stock_input_preview(stock.target, (T21_SOURCE,))
    preview.pop("stock_hashboard_selectors")
    return {
        **preview,
        "board_target": target,
        "controller_input_target": stock.target,
        "model_commands": [command.replace(f"--board-target {stock.target} ", f"--board-target {target} ")
                           for command in preview["model_commands"]],
    }


def _t21_reference_readiness(target: str) -> FlashReadinessRow:
    zynq = target == t21_reference.ZYNQ_TARGET
    controller = "Xilinx Zynq" if zynq else "Cvitek CV1835"
    preview = _t21_reference_preview(target)
    return FlashReadinessRow(
        model="Antminer T21",
        control_board=f"{controller}, {t21_reference.HASHBOARD} development reference",
        board_family="am2" if zynq else "cv1835",
        board_target=target,
        toolbox_state="signed-t21-reference-model",
        toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
        sdcard_commands=(preview["export_command"], *preview["model_commands"]),
        artifacts=(T21_SOURCE, "QEMU-MODEL.json",
                   "internal development notes"),
        blockers=("Physical startup, hashing, cooling and OTA remain pending for BHB68701-.",),
        next_steps=("Prepare the exact signed BHB68701- development model for the selected controller.",),
        verdict="signed-reference-cpu-model-only",
        public_install_state="diagnostic-host-file-only",
        install_path_class="Signed T21 model with authenticated FR-1.20 controller inputs",
        sd_boot_class="Required-key U-Boot and QEMU idle management",
        toolbox_install_class="Ordinary-file verification, preparation and recovery" if zynq
        else "Ordinary-file verification and preparation",
        route_kind="host-artifact-only",
        evidence_route_kind="diagnostic-host-artifact",
        proof_ceiling="Signed management model and exact selector evidence for BHB68701-",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
        model_hashboard_selectors=(t21_reference.HASHBOARD,),
    )


BB_STOCK_BOOT_INPUT_TARGETS = BB_ZIP_STOCK_BOOT_INPUT_TARGETS + BB_MERGED_STOCK_BOOT_INPUT_TARGETS
BB_S19J_PRO_PLUS_TARGET = "am3-bb-s19jpro-plus"


def bb_model_commands(board_target: str) -> tuple[str, ...]:
    """Point exact BBCtrl model owners to the ordinary-file workflow."""
    from dcent_toolbox.core.am3_bb_volatile_model import PROFILES

    reference_models = BB_REFERENCE_MODELS.get(board_target)
    if reference_models:
        stock = (f" --stock-bmu <{BB_MERGED_STOCK_BOOT_INPUT_SOURCES[board_target]}>"
                 if board_target == BB_S19J_PRO_NOPIC_TARGET else "")
        sources = tuple(
            (f"--hashboard {profile.hashboard} " if len(reference_models) > 1 else "")
            + f"--profile-evidence <{profile.evidence_filename}>{stock}"
            for profile in reference_models
        )
    elif board_target in BB_MERGED_STOCK_BOOT_INPUT_TARGETS and board_target in PROFILES:
        if hashboard := PROFILES[board_target].hashboard:
            sources = (f"--hashboard {hashboard} --stock-bmu <{BB_MERGED_STOCK_BOOT_INPUT_SOURCES[board_target]}>",)
        else:
            sources = ("--stock-bmu <exact-stock.bmu>",)
    elif board_target in PROFILES:
        sources = ("--stock-archive <exact-stock.zip>",)
    else:
        return ()
    commands = []
    for source in sources:
        options = (f"--board-target {board_target} --image <signed-model.img-or-img.gz> {source} "
                   "--trusted-key <development-public.pem> --expected-image-sha256 <independently-retained-raw-digest>")
        commands.extend((f"dcent sdcard bb-model verify {options}",
                         f"dcent sdcard bb-model prepare {options} --output <new-model.img>"))
    return tuple(commands)


def _bb_reference_model_readiness(board_target: str) -> FlashReadinessRow:
    profiles = BB_REFERENCE_MODELS[board_target]
    hashboards = ", ".join(profile.hashboard for profile in profiles)
    commands = bb_model_commands(board_target)
    stock_blocker = "Exact Bitmain BBCtrl stock roles and resident loader admission are unverified."
    if board_target in (BB_S19J_PRO_NOPIC_TARGET, BB_S19_CLASSIC.target):
        stock_blocker = "The rooted 2022 BBCtrl stock roles and separately signed DCENT_OS media need resident loader qualification."
    return FlashReadinessRow(
        model=profiles[0].model,
        control_board=f"AM335x BeagleBone BB / {hashboards}",
        board_family="am3-bb",
        board_target=board_target,
        toolbox_state="signed-volatile-cpu-model",
        toolbox_routes=(),
        sdcard_state="signed-bbctrl-cpu-model-host-file-only",
        sdcard_commands=commands,
        artifacts=(f"{hashboards} signed CPU-model .img or .img.gz",
                   *(profile.evidence_filename for profile in profiles)),
        blockers=(stock_blocker,
                  "Physical cold boot, persistent storage, hashing and cooling need exact hardware qualification."),
        next_steps=commands,
        verdict="volatile-cpu-model-host-file-only",
        public_install_state="evidence-only-no-dcent-install-authority",
        install_path_class="Signed ordinary-file BBCtrl CPU model",
        sd_boot_class="Portable model media with automatic boot disabled",
        toolbox_install_class="Authenticated ordinary-file verification and preparation",
        route_kind="host-artifact-only",
        dcent_route_kind="none",
        evidence_route_kind="signed-volatile-cpu-model",
        proof_ceiling=f"Exact {hashboards} CPU model media, independent image and signature verification, and host readback.",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
        model_hashboard_selectors=tuple(profile.hashboard for profile in profiles),
    )


def _bb_merged_stock_readiness(board_target: str, model: str) -> FlashReadinessRow:
    row = FlashReadinessRow(
        model=model, control_board="AM335x BeagleBone BB", board_family="am3-bb", board_target=board_target,
        toolbox_state="authenticated-bbctrl-stock-merge-boot-inputs", toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED, sdcard_commands=(), artifacts=(),
        blockers=("Physical SD boot and resident loader admission require exact hardware qualification.",
                  "Actual PIC population, enabled chains, hashing and cooling need unit evidence."),
        next_steps=(), verdict="authenticated-stock-boot-inputs",
        sd_boot_class="Exact physical SD boot unqualified", toolbox_install_class="Ordinary-file stock boot input export",
        route_kind="host-artifact-only", dcent_route_kind="none", install_route_available=False,
        customer_writable=False, flash_allowed=False, mining_claimed=False,
    )
    if board_target != BB_S19J_PRO_PIC.target:
        return row
    from dcent_toolbox.core.am3_bb_volatile_model import S19J_PRO_PIC as pic_model

    return replace(row, sdcard_commands=bb_model_commands(board_target),
                   artifacts=(f"{pic_model.hashboard} signed CPU-model image, public key and independent raw digest",),
                   proof_ceiling=f"{pic_model.hashboard} volatile CPU model and ordinary-file readback evidence.",
                   model_hashboard_selectors=(pic_model.hashboard,))


def _xp_plus_fit_model_readiness(target: str, family: str, controller: str) -> FlashReadinessRow:
    options = (f"--board-target {target} --image <signed-model.img-or-img.gz> "
               "--trusted-key <development-public.pem> --expected-image-sha256 <independent-raw-digest>")
    commands = (f"dcent sdcard s19xpplus-model verify {options}",
                f"dcent sdcard s19xpplus-model prepare {options} --output <new-model.img>")
    return FlashReadinessRow(
        model="Antminer S19 XP+", control_board=f"{controller} / BHB68707", board_family=family, board_target=target,
        toolbox_state="signed-volatile-cpu-model", toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED, sdcard_commands=commands,
        artifacts=("BHB68707 signed CPU-model .img or .img.gz", "development public key and independent raw SHA-256"),
        blockers=("Exact Bitmain boot and recovery inputs remain unavailable for this controller.",
                  "Physical cold boot, resident loader admission, persistent storage, hashing and cooling remain unverified."),
        next_steps=commands, verdict="volatile-cpu-model-host-file-only",
        public_install_state="evidence-only-no-dcent-install-authority",
        install_path_class="Signed ordinary-file BHB68707 CPU model",
        sd_boot_class="Required-key U-Boot FIT, Linux and volatile idle in QEMU",
        toolbox_install_class="Authenticated ordinary-file verification and preparation",
        route_kind="host-artifact-only", dcent_route_kind="none", evidence_route_kind="signed-volatile-cpu-model",
        proof_ceiling="BHB68707 development card authentication, ordinary-file readback and isolated CPU model."
                      " Physical boot authorization and hardware operation remain unverified.",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False, customer_writable=False, flash_allowed=False, mining_claimed=False,
    )


def _with_bb_stock_inputs(row: FlashReadinessRow) -> FlashReadinessRow:
    preview = _bb_stock_input_preview(row.board_target)
    stock_commands = tuple(preview[key] for key in ("plan_command", "export_command", "resume_command", "verify_command"))
    commands = (*row.sdcard_commands, *stock_commands)
    # S19 (88) retains its separate pinned vendor image. Offer authenticated
    # stock-input inspection alongside that exact evidence route.
    if row.board_target in BB_MERGED_STOCK_BOOT_INPUT_TARGETS and row.board_target != "am3-bb-s19-88":
        commands = (*stock_commands, *row.sdcard_commands)
        row = replace(
            row,
            toolbox_state="authenticated-bbctrl-stock-merge-boot-inputs",
            verdict="authenticated-stock-boot-inputs",
            public_install_state="evidence-only-no-dcent-install-authority",
            install_path_class=("Authenticated exact Bitmain boot inputs and separate held vendor evidence"
                                if row.board_target == BB_S19J_PRO_A.target else "Authenticated exact Bitmain boot inputs"),
            evidence_route_kind="authenticated-stock-input-export",
            proof_ceiling=(f"{preview['proof_ceiling']} {row.proof_ceiling}"
                           if row.board_target in (*BB_REFERENCE_MODELS, BB_S19J_PRO_PIC.target) else preview["proof_ceiling"]),
            evidence_route_host_file_materialization_available=True,
        )
    return replace(
        row,
        artifacts=(*row.artifacts, *preview["source_artifacts"]),
        sdcard_commands=commands,
        next_steps=tuple(dict.fromkeys((*row.next_steps, preview["plan_command"], *bb_model_commands(row.board_target)))),
    )


_CV_STOCK_INPUT_SOURCES = {
    cv1835_stock_boot_inputs.T21.target: (T21_SOURCE,),
    CV_S19_FAMILY.target: (S19_FAMILY_SOURCE,),
    CV_S19_PRO.target: (S19_PRO_SOURCE,),
    CV_S19J_XP.target: (S19J_XP_SOURCE,),
    cv1835_stock_boot_inputs.S19_XP.target: (cv1835_stock_boot_inputs.S19_XP_SOURCE,),
    CV_S19J_PRO.target: (S19J_PRO_SOURCE,),
    CV_S19J_PRO_A.target: (S19J_PRO_A_SOURCE,),
    CV_S19J_PRO_PLUS.target: (S19J_PRO_PLUS_SOURCE,),
    CV_S19_XP_HYDRO.target: S19_XP_HYDRO_SOURCES,
    CV_S21_PLUS_HYDRO.target: ("Antminer-S21+-Hyd.-merge-release-20250219073020.bmu",),
    **{profile.target: (source,) for profile, (source, _) in CV_NOPIC_STOCK_INPUTS.items()},
}
_CV_STOCK_TOPOLOGY = {profile.target: topology for profile, topology in cv1835_stock_boot_inputs.STOCK_TOPOLOGIES.items()}
_CV_NOPIC_TOPOLOGY = {profile.target: topology for profile, (_, topology) in CV_NOPIC_STOCK_INPUTS.items()}
_CV_NOPIC_MODELS = {
    "cv1835-s19jpro-nopic": "Antminer S19j Pro NoPIC",
    "cv1835-s19jpro-plus-nopic": "Antminer S19j Pro Plus NoPIC",
    "cv1835-s19kpro-nopic": "Antminer S19k Pro NoPIC (BHB56902, BHB56903, BHB56907)",
}
CVITEK_U3_MODEL_SCOPE = "Signed Cortex-A53 development model and rooted Zynq product lineage. Cvitek stock-loader admission and physical SD boot remain unverified."


def cvitek_model_commands(target: str) -> tuple[str, ...]:
    if target in _CV_NOPIC_TOPOLOGY or target == s19k_reference.CVITEK_TARGET:
        command = "cvitek-nopic-model"
    elif target in CVITEK_MODEL_LINEAGE:
        command = "cvitek-model"
    else:
        return ()
    args = f"--board-target {target} --package <signed-model-directory> --receipt-sha256 <independent-receipt-sha256>"
    return (f"dcent sdcard {command} verify {args}", f"dcent sdcard {command} prepare {args} --output <new-model-dir>")


def _cv_stock_input_preview(target: str, filenames: tuple[str, ...]) -> StockBootInputPreview:
    source = f"--board-target {target} --stock-bmu {quote(filenames[0])}"
    output = f"--directory ./{target}-stock-boot"
    topology = _CV_NOPIC_TOPOLOGY.get(target)
    identity = {}
    if topology is not None:
        identity = {"stock_hashboard_selectors": list(topology.hashboards),
                    "original_psu_from_publisher": CV_NOPIC_ORIGINAL_PSU}
    if target == cv1835_stock_boot_inputs.T21.target:
        identity["stock_hashboard_selectors"] = list(t21_stock_topology.HASHBOARDS)
    elif topology := _CV_STOCK_TOPOLOGY.get(target):
        identity["stock_hashboard_selectors"] = list(topology.selectors)
    if commands := cvitek_model_commands(target):
        identity["model_commands"] = list(commands)
    return {
        "board_target": target,
        "source_artifacts": list(filenames),
        "plan_command": f"dcent sdcard boot-inputs inspect {source}",
        "export_command": f"dcent sdcard boot-inputs export {source} {output}",
        "resume_command": f"dcent sdcard boot-inputs resume {source} {output}",
        "verify_command": f"dcent sdcard boot-inputs verify {source} {output}",
        "proof_ceiling": "Independently rooted stock roles; resident-loader admission and physical SD boot are unverified.",
        **identity,
    }


def _cv_stock_input_readiness_row(model: str, target: str, *, related: Optional[FlashReadinessRow] = None) -> FlashReadinessRow:
    preview = _cv_stock_input_preview(target, _CV_STOCK_INPUT_SOURCES[target])
    model_commands = tuple(preview.get("model_commands", ()))
    row = FlashReadinessRow(
        model=model,
        control_board="Cvitek CV1835",
        board_family="cv1835",
        board_target=target,
        toolbox_state="authenticated-stock-input-export",
        toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
        sdcard_commands=(*[preview[key] for key in ("plan_command", "export_command", "resume_command", "verify_command")],
                         *model_commands),
        artifacts=tuple(preview["source_artifacts"]),
        blockers=("The modeled Cvitek controller uses a development FIT trust root. Physical SD and persistent installation require separate qualification.",),
        next_steps=(preview["plan_command"], preview["export_command"], *model_commands),
        verdict="independently-rooted-stock-inputs",
        public_install_state="evidence-only-no-dcent-install-authority",
        install_path_class="Authenticated stock inputs for a signed development boot model",
        sd_boot_class="Exact physical SD boot unqualified",
        toolbox_install_class="Ordinary-file stock role verification and export",
        route_kind="host-artifact-only",
        dcent_route_kind="none",
        evidence_route_kind="authenticated-stock-input-export",
        evidence_route_host_file_materialization_available=True,
        proof_ceiling=preview["proof_ceiling"],
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
    )
    if related is None:
        return row
    return replace(row, sdcard_commands=(*row.sdcard_commands, *related.sdcard_commands),
                   artifacts=(*row.artifacts, *related.artifacts), blockers=(*row.blockers, *related.blockers),
                   next_steps=(*row.next_steps, *related.next_steps))


def _cvitek_u3_development_model_row() -> FlashReadinessRow:
    commands = cvitek_model_commands(CVITEK_U3_TARGET)
    return FlashReadinessRow(
        model="Antminer U3S21EXPH", control_board="Cvitek CV1835", board_family="cv1835", board_target=CVITEK_U3_TARGET,
        toolbox_state="signed-management-cpu-model", toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED, sdcard_commands=commands,
        artifacts=(U3_STOCK_FILENAME, "internal development notes"),
        blockers=(CVITEK_U3_MODEL_SCOPE,), next_steps=commands,
        verdict="signed-development-cpu-model", public_install_state="evidence-only-no-dcent-install-authority",
        install_path_class="Ordinary-file signed development SD preparation", sd_boot_class="Exact physical SD boot unqualified",
        toolbox_install_class="Verified ordinary-file model copy", route_kind="host-artifact-only", dcent_route_kind="none",
        evidence_route_kind="signed-development-cpu-model", evidence_route_host_file_materialization_available=True,
        proof_ceiling=CVITEK_U3_MODEL_SCOPE, install_route_available=False, customer_writable=False, flash_allowed=False,
        mining_claimed=False,
    )


def _s19j_xp_cvitek_reference_readiness() -> FlashReadinessRow:
    stock = _cv_stock_input_preview(CV_S19J_XP.target, (S19J_XP_SOURCE,))
    commands = (stock["export_command"], *cvitek_model_commands(S19J_XP_DASHED_TARGET))
    return FlashReadinessRow(
        model="Antminer S19j XP", control_board="Cvitek CV1835, BHB56804- development reference",
        board_family="cv1835", board_target=S19J_XP_DASHED_TARGET,
        toolbox_state="signed-cvitek-reference-model", toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED, sdcard_commands=commands,
        artifacts=(S19J_XP_SOURCE, "QEMU-MODEL.json", "internal development notes"),
        blockers=("Physical S19j XP BHB56804- EEPROM identity, SD boot, hashing, and cooling remain unverified.",),
        next_steps=commands, verdict="signed-reference-cpu-model-only",
        public_install_state="diagnostic-host-file-only", route_kind="host-artifact-only", dcent_route_kind="none",
        install_path_class="Signed Cvitek reference model with separate plain Bitmain stock inputs",
        sd_boot_class="Read-only required-key FIT and Cortex-A53 development management",
        toolbox_install_class="Ordinary-file model verification and preparation",
        evidence_route_kind="diagnostic-host-artifact",
        proof_ceiling="Exact BHB56804- development identity using the authenticated plain BHB56804 stock kernel.",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False, customer_writable=False, flash_allowed=False, mining_claimed=False,
        model_hashboard_selectors=(S19J_XP_DASHED_HASHBOARD,),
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
        else f"An exact {model} BBCtrl sd2nand recovery ZIP remains to be located."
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


_ZYNQ_STOCK_SOURCES = {
    ZYNQ_S19A.target: ZYNQ_S19A_SOURCE,
    ZYNQ_S19A_PRO.target: ZYNQ_S19A_PRO_SOURCE,
    ZYNQ_S19J.target: ZYNQ_S19J_SOURCE,
    ZYNQ_S19J_PRO_PIC.target: ZYNQ_S19J_PRO_PIC_SOURCE,
    ZYNQ_S19J_PRO_PLUS.target: ZYNQ_S19J_PRO_PLUS_SOURCE,
    ZYNQ_S19_XP.target: ZYNQ_S19_XP_SOURCE,
}


def _zynq_stock_commands(target: str, source: str) -> dict[str, str]:
    target_arg = f"--board-target {target}"
    destination = f"./{target.removeprefix('am2-').removeprefix('xil-')}-zynq-stock-boot"
    stock_args = f"{target_arg} --stock-bmu {quote(source)} --directory {destination}"
    install_args = f"{target_arg} --payload {quote(source)}"
    return {
        "plan_command": f"dcent sdcard install {install_args} --dry-run",
        "export_command": f"dcent sdcard install {install_args} --output {destination}",
        "resume_command": f"dcent sdcard boot-inputs resume {stock_args}",
        "verify_command": f"dcent sdcard boot-inputs verify {stock_args}",
    }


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
                "python projects/dcentos/scripts/build_am2_xilinx_legacy_ramdisk.py "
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

    if board_target == ZYNQ_S19J_XP.target:
        current, historical = S19J_XP_SOURCE_FILENAMES
        rooted = _signed_zynq_stock_model_readiness_row(
            model, "Xilinx Zynq AM2 (BHB56XXX)", board_target, current,
            evidence_commands=commands, evidence_artifacts=(historical, artifact_note),
        )
        return replace(
            rooted,
            blockers=(*rooted.blockers, "The separate held vendor recovery image can run its original NAND installer."),
        )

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

    row = FlashReadinessRow(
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
    if stock_source := _ZYNQ_STOCK_SOURCES.get(board_target):
        stock = _zynq_stock_commands(board_target, stock_source)
        return replace(
            row,
            toolbox_state="authenticated-stock-input-export",
            sdcard_commands=(*stock.values(), *commands),
            artifacts=(stock_source, *row.artifacts),
            next_steps=(stock["plan_command"], *row.next_steps),
            verdict="independently-rooted-stock-inputs",
            public_install_state="evidence-only-no-dcent-install-authority",
            install_path_class="Authenticated Bitmain stock roles and separate vendor recovery archive",
            toolbox_install_class="Ordinary-file stock role verification and export",
            route_kind="host-artifact-only",
            evidence_route_kind="authenticated-stock-input-export",
            proof_ceiling="Independently rooted stock roles; resident-loader admission and physical SD boot are unverified.",
            evidence_route_host_file_materialization_available=True,
            install_route_available=False,
            customer_writable=False,
            flash_allowed=False,
            mining_claimed=False,
        )
    if board_target == S19_PRO_HYDRO_120_ARCHIVE_TARGET:
        return replace(
            row,
            artifacts=(*row.artifacts,
                       "internal development notes"),
            blockers=("Issuer-verified stock boot roles for this variant require an exact OEM source.", *row.blockers[1:]),
            next_steps=(f"dcent recovery xilinx-held {board_target} --json",
                        f"dcent board-advisor --board-target {S19_PRO_HYDRO_120_TARGET}"),
            install_path_class="Held vendor archive for registered HHB30601 identity. Installable target absent.",
            proof_ceiling="exact held vendor archive custody",
            install_route_available=False,
        )
    return row


def _xilinx_held_media_readiness_row(
    profile: XilinxHeldMediaProfile,
) -> FlashReadinessRow:
    """Expose the held archive alongside any independently qualified native path."""

    command = f"dcent recovery xilinx-held {profile.board_target} --json"
    artifact = f"{profile.relative_path} ({profile.size_bytes} bytes; SHA256 {profile.sha256})"
    if profile.board_target in {"am2-s17e", "am2-t17e"}:
        return _signed_native_sd_model_row(
            profile.model, profile.board_target, "BM1396",
            evidence_commands=(command,), evidence_artifacts=(artifact,),
        )
    if profile.board_target in BM1397_NATIVE_SD_MODEL_DIGESTS:
        return _bm1397_native_sd_model_row(
            profile.model, profile.board_target, evidence_commands=(command,), evidence_artifacts=(artifact,),
        )
    if profile.board_target == "am2-xil-s21e-xp-hydro":
        return _signed_zynq_stock_model_readiness_row(
            profile.model, "Xilinx Zynq H6HB70602", profile.board_target,
            profile.relative_path.rsplit("/", 1)[-1],
            evidence_commands=(command, *_H6_ZYNQ_MODEL_COMMANDS), evidence_artifacts=(
                artifact,
                "FR-1.56(260227-S21e XP Hyd.).bmu",
                "internal development notes",
            ),
        )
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
        artifacts=(artifact,),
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
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
        sdcard_commands=(command,),
        artifacts=artifacts,
        blockers=(
            "A first-party cold SD install needs exact board and resident-loader admission evidence.",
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
        sd_boot_class="Exact board SD boot unqualified",
        toolbox_install_class="No install or recovery-write authority",
    )


def _cv1835_s19_series_model_row(target: str) -> FlashReadinessRow:
    profile = S19_SERIES_RUNTIME_PROFILES[target]
    archive = profile.relative_path.name
    stock = _cv_stock_input_preview(CV_S19_FAMILY.target, (S19_FAMILY_SOURCE,))
    build = (
        "python3 projects/dcentos/scripts/build_cv1835_qemu_sd.py "
        f"--board-target {target} --variant-archive {quote(archive)} "
        f"--stock-bmu {quote(S19_FAMILY_SOURCE)} --stock-inputs ./cv1835-s19-stock-boot "
        "--pid1 <exact-model-init> --daemon <pinned-dcentrald> --model-loader <upstream-u-boot.bin> "
        "--model-tree <qemu.dtb> --model-fit-checker <fit_check_sign> --output <new-model-directory>"
    )
    model_name = "Antminer S19j" if profile.model_key == "s19j" else profile.model
    return FlashReadinessRow(
        model=model_name, control_board="Cvitek CV1835", board_family="cv1835", board_target=target,
        toolbox_state="signed-management-cpu-model", toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
        sdcard_commands=("dcent package cv1835-variant-evidence --json", build),
        artifacts=(archive, "internal development notes"),
        blockers=("Physical SD boot, resident-loader trust, and board-specific eMMC recovery require qualification.",),
        next_steps=(stock["plan_command"], stock["export_command"], build),
        verdict="signed-management-cpu-model", public_install_state="model-artifact-only",
        install_path_class="Signed QEMU model with exact archive identity and a shared stock kernel",
        sd_boot_class="QEMU management boot verified", toolbox_install_class="Ordinary model files",
        route_kind="host-artifact-only", dcent_route_kind="none", evidence_route_kind="signed-management-cpu-model",
        proof_ceiling="Verified vendor model metadata and signed Cortex-A53 development boot",
        evidence_route_host_file_materialization_available=True, install_route_available=False,
        customer_writable=False, flash_allowed=False, mining_claimed=False,
    )


def _am1_s9se_detect_only_row() -> FlashReadinessRow:
    return _native_c43_sd_row("am1-s9se", "Antminer S9 SE")


def _am1_s9k_detect_only_row() -> FlashReadinessRow:
    return _native_c43_sd_row("am1-s9k", "Antminer S9k")


def _native_c43_sd_row(target: str, model: str) -> FlashReadinessRow:
    from dcent_toolbox.core.install_methods import native_am1_sd_available
    allowed = native_am1_sd_available(target)
    state = "experimental-native-sd" if allowed else "native-sd-image-admission-pending"
    return FlashReadinessRow(
        model=model, control_board="Ctrl_C43 / XC7Z007S 256 MiB", board_family="am1", board_target=target,
        toolbox_state=state, toolbox_routes=("native-sd-" + target,), sdcard_state=state,
        sdcard_commands=(f"dcent sdcard install --board-target {target} --payload <image-or-directory> --dry-run",),
        artifacts=("dcentos-sd.img + dcentos-sd.img.manifest.json (exact target required)",),
        blockers=() if allowed else ("Current card validation and generated removable-media admission are pending.",),
        next_steps=("Select the exact native C43 image in the SD-card wizard; it verifies the image and manifest before writing.",
                    "Optional SSH: place your Ed25519 public key in DCENT_SSH_KEY.pub on the FAT partition before first boot.",
                    "Check the exact PCB boot selector; complete dashboard setup, save a pool and select Start Mining. Physical qualification remains pending."),
        verdict=state, public_install_state="experimental-sd-only" if allowed else "sd-admission-pending",
        install_path_class="Native removable-media boot", sd_boot_class="C43 native FAT/ext2/ext4 SD image",
        toolbox_install_class="Exact SD consumer implemented; persistent NAND installation unavailable",
        install_route_available=allowed, customer_writable=allowed, flash_allowed=False,
        route_status="SD_ONLY" if allowed else "SD_ADMISSION_PENDING", mining_claimed=False,
    )


def _signed_native_sd_model_row(
    model: str,
    board_target: str,
    asic: str,
    *,
    routes: tuple[str, ...] = (),
    evidence_commands: tuple[str, ...] = (),
    evidence_artifacts: tuple[str, ...] = (),
) -> FlashReadinessRow:
    """Describe the exact development SD path exercised by the installed Toolbox."""
    family = board_target.partition("-")[0]
    policy = policy_for(board_target)
    writable = bool(policy and policy.external_media_write_allowed)
    version = "0.10.0"
    sd = f"dcent sdcard install --board-target {board_target}"
    current = "dcent sdcard current-native"
    source = f"--board-target {board_target} --image <signed-development-image> --release-version {version}"
    donor_notes = {
        "am2-s19": ("Plain S19 must not be inferred from S19 Pro or S19j Pro hardware.",),
        "am2-s17p": ("The separate legacy AM2/S17 donor has no matching detached donor signature. "
                     "Its removable-media builder is not a NAND installer.",),
    }
    return FlashReadinessRow(
        model=model,
        control_board=f"Xilinx Zynq {family.upper()} ({asic} native SD)",
        board_family=family,
        board_target=board_target,
        toolbox_state="signed-development-sd-host-validated",
        toolbox_routes=routes,
        sdcard_state=SDCARD_STATE_NATIVE_MODEL_QUALIFIED,
        sdcard_commands=(
            f"{sd} --payload <signed-development-image> --release-version {version} --dry-run",
            f"{current} prepare {source} --output <new-folder>",
            f"dcent sdcard first-boot {source} --dhcp --output <new-folder>",
            f"{current} update {source} --current-image <offline-snapshot> --output <new-folder>",
            *evidence_commands,
        ),
        artifacts=(
            f"dcentos-{board_target}-DEVELOPMENT_ONLY.img and matching signed sidecars",
            *evidence_artifacts,
        ),
        blockers=(
            "Physical SD boot, FPGA startup, hashing and cooling still need exact-board validation.",
            "Persistent first install and stock OTA require an independently qualified entry, writer and restore path.",
            *donor_notes.get(board_target, ()),
        ),
        next_steps=(
            "Use the maintained development image for this exact target with its independently trusted release key.",
            "Verify it locally with the installer dry run, then prepare an ordinary card file with optional first-boot settings.",
            "Use current-native update on an offline full-card snapshot to carry DATA into another signed version.",
        ),
        verdict=SDCARD_STATE_NATIVE_MODEL_QUALIFIED,
        public_install_state="development-signed-sd-physical-boot-pending",
        install_path_class="Exact native SD development path with settings and recovery",
        sd_boot_class="Signed ARM model boot qualified; physical boot pending",
        toolbox_install_class="Exact SD consumer and ordinary-file rollback",
        route_kind="signed-native-sd",
        dcent_route_kind="signed-native-sd",
        proof_ceiling="Signed image and installed Toolbox settings/recovery, with isolated ARM startup",
        install_route_available=writable,
        customer_writable=writable,
        flash_allowed=False,
        route_status="SD_MODEL_QUALIFIED",
        mining_claimed=False,
    )


def _bm1397_native_sd_model_row(
    model: str, board_target: str, *, evidence_commands: tuple[str, ...] = (),
    evidence_artifacts: tuple[str, ...] = (),
) -> FlashReadinessRow:
    digest = BM1397_NATIVE_SD_MODEL_DIGESTS[board_target]
    return _signed_native_sd_model_row(
        model, board_target, "BM1397", evidence_commands=evidence_commands,
        evidence_artifacts=(
            f"Model-qualified development image SHA-256 {digest}",
            "Compact signed development SD variant, 127,926,272 bytes, with host-verified settings and rollback",
            *evidence_artifacts,
        ),
    )


def _am1_sibling_sd_commands(board_target: str) -> tuple[str, ...]:
    artifact = f"dcent sdcard am1-sibling-artifact --board-target {board_target} --bundle <typed-bundle>"
    return (
        f"{artifact} --json",
        f"{artifact} --output <new-regular.img>",
        f"dcent package am1-sibling-evidence {board_target} --json",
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
        sdcard_commands=_am1_sibling_sd_commands(board_target),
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
    """Expose exact AM1 host preparation and its separate media policy."""

    policy = policy_for(board_target)
    command = f"dcent sdcard am1-artifact --board-target {board_target}"
    review = f"{command} --bundle <exact-bundle>"
    commands = (f"{review} --json", f"{review} --output <new-regular.img>")
    readback_steps: tuple[str, ...] = ()
    archive_placeholder = {
        "am1-s9d": "<s9d-3.8.6.zip>",
        "am1-t9plus": "<t9plus-recovery.zip>",
    }.get(board_target)
    if archive_placeholder:
        donor = f"--recovery-archive {archive_placeholder}"
        commands = (
            f"{review} {donor} --json",
            f"{review} {donor} --output <new-regular.img>",
            f"{command} --verify-image <transferred.img> {donor} --image-sha256 <retained-sha256> --json",
        )
        readback_steps = (f"Run {commands[2]} with the digest retained at preparation to verify a transferred image.",)
    blockers = (
        "The exact held model recovery archive and common AM1 boot/load contract authorize host artifact generation only.",
        "The physical SD selector position is not independently pinned for this exact PCB/model tuple.",
        runtime_ceiling,
    )
    row = FlashReadinessRow(
        model=model,
        control_board="Xilinx Zynq AM1 / C5-class",
        board_family="am1",
        board_target=board_target,
        toolbox_state="experimental-host-artifact-builder",
        toolbox_routes=(),
        sdcard_state="experimental-image-and-guarded-media-writer-ready",
        sdcard_commands=(*commands, "dcent sdcard write <new-regular.img> --device <sd-device>"),
        artifacts=("exclusive-created regular FAT image plus SHA256-bound manifest",),
        blockers=(
            *blockers,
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
    if policy and policy.external_media_write_allowed:
        return row
    return replace(
        row,
        sdcard_state="experimental-host-artifact-only",
        sdcard_commands=commands,
        blockers=(
            *blockers,
            "The exact removable-media policy denies card writes. Physical boot and mining remain unwitnessed.",
        ),
        next_steps=(
            f"Run {commands[0]} to review the exact bundle without output.",
            f"Run {commands[1]} to prepare a regular FAT image and its readback manifest.",
            *readback_steps,
        ),
        verdict="experimental-host-artifact-only",
        public_install_state="experimental-host-artifact-only-no-media-write-authority",
        install_path_class="Experimental ordinary host artifact",
        sd_boot_class="Exact-bundle host image builder with FAT readback",
        toolbox_install_class="Ordinary-file review and preparation",
        evidence_route_kind="am1-legacy-host-artifact",
        proof_ceiling="exact-held-bytes-host-artifact-only",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        route_status="HOST_ARTIFACT_ONLY",
        mining_claimed=False,
    )


def _signed_zynq_stock_model_readiness_row(
    model: str, control_board: str, target: str, stock_file: str,
    *, evidence_commands: tuple[str, ...] = (), evidence_artifacts: tuple[str, ...] = (),
) -> FlashReadinessRow:
    return FlashReadinessRow(
        model=model,
        control_board=control_board,
        board_family="am2",
        board_target=target,
        toolbox_state="authenticated-stock-input-export",
        toolbox_routes=(),
        sdcard_state="stock-input-export-and-idle-cpu-model",
        sdcard_commands=(
            f"dcent sdcard install --board-target {target} --payload <stock.bmu> --dry-run",
            f"dcent sdcard install --board-target {target} --payload <stock.bmu> --output <new-input-dir>",
            f"dcent sdcard boot-inputs verify --board-target {target} --stock-bmu <stock.bmu> --directory <input-dir>",
        ) + evidence_commands,
        artifacts=(stock_file,) + evidence_artifacts,
        blockers=("Physical SD boot, resident loader admission, hashing and cooling remain pending.",),
        next_steps=("Verify the original BMU and export its boot files for the exact signed development model.",),
        verdict="idle-cpu-model-only",
        public_install_state="development-input-export-only",
        install_path_class="Authenticated model inputs and signed development runtime",
        sd_boot_class="Signed idle CPU model with physical boot pending",
        toolbox_install_class="Ordinary-file stock input export",
        evidence_route_kind="authenticated-stock-input-export",
        proof_ceiling="signed-idle-cpu-model",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
    )


def _zynq_model_commands(board_target: str, command: str = "s19-nopic-model") -> tuple[str, ...]:
    options = f"--board-target {board_target} --package <model-dir> --receipt-sha256 <independent-receipt-sha256>"
    prefix = f"dcent sdcard {command}"
    return (f"{prefix} verify {options}",
            f"{prefix} prepare {options} --output <new-model-dir>",
            f"{prefix} recover --board-target {board_target} "
            "--current-package <current-model-dir> --current-receipt-sha256 <current-receipt-sha256> "
            "--replacement-package <replacement-model-dir> --replacement-receipt-sha256 <replacement-receipt-sha256> "
            "--used-card <ordinary-used-model.raw> --output <new-recovered-model-dir>")


def _s19j_xp_zynq_reference_preview() -> StockBootInputPreview:
    source = S19J_XP_SOURCE_FILENAMES[0]
    target = s19j_xp_reference.TARGET
    return {
        "board_target": target, "controller_input_target": ZYNQ_S19J_XP.target,
        "source_artifacts": [source],
        "proof_ceiling": "Required-key BHB56804- development FIT with the plain BHB56804 February 2025 Zynq kernel.",
        "model_commands": list(_zynq_model_commands(target, s19j_xp_reference.COMMAND)[:2]),
        **_zynq_stock_commands(ZYNQ_S19J_XP.target, source),
    }


def _s19j_xp_zynq_reference_readiness() -> FlashReadinessRow:
    preview = _s19j_xp_zynq_reference_preview()
    commands = (preview["export_command"], *preview["model_commands"])
    return FlashReadinessRow(
        model="Antminer S19j XP", control_board="Zynq-7007, BHB56804- development reference",
        board_family="am2", board_target=s19j_xp_reference.TARGET,
        toolbox_state="signed-zynq-reference-model", toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED, sdcard_commands=commands,
        artifacts=(S19J_XP_SOURCE_FILENAMES[0], "QEMU-MODEL.json",
                   "internal development notes"),
        blockers=("Physical BHB56804- EEPROM identity, resident-loader admission, hashing and cooling remain unverified.",),
        next_steps=commands, verdict="signed-reference-cpu-model-only",
        public_install_state="diagnostic-host-file-only", route_kind="host-artifact-only", dcent_route_kind="none",
        install_path_class="Signed Zynq reference model with separate plain Bitmain stock inputs",
        sd_boot_class="Required-key FIT and Cortex-A9 development management",
        toolbox_install_class="Ordinary-file model verification and preparation",
        evidence_route_kind="diagnostic-host-artifact", proof_ceiling=preview["proof_ceiling"],
        evidence_route_host_file_materialization_available=True,
        install_route_available=False, customer_writable=False, flash_allowed=False, mining_claimed=False,
        model_hashboard_selectors=(s19j_xp_reference.HASHBOARD,),
    )


_S19K_ZYNQ_REFERENCE_EXPORT = (
    "dcent sdcard boot-inputs export --board-target am2-s19kpro-bhb56902 --stock-bmu <FR-1.28.bmu> "
    "--directory <new-controller-inputs>"
)
_S19K_DASHED_REFERENCE_NOTE = "internal development notes"
_S21E_ZYNQ_MODEL_COMMANDS = _zynq_model_commands(S21E_HYDRO.target, "s21e-hydro-model")
_H6_ZYNQ_TARGET = "am2-xil-s21e-xp-hydro"
_H6_ZYNQ_MODEL_COMMANDS = _zynq_model_commands(_H6_ZYNQ_TARGET, "s21e-xp-h6-model")
_S21_HV_MODEL_COMMANDS = {
    target: _zynq_model_commands(target, "s21-hydro-hv-model") for target in _S21_HYDRO_HV
}


def _s19k_zynq_reference_readiness(profile: ReferenceProfile) -> FlashReadinessRow:
    dashed = profile.target == s19k_reference.ZYNQ_TARGET
    return FlashReadinessRow(
        model="Antminer S19k Pro NoPIC",
        control_board=f"Xilinx Zynq, {profile.hashboard} development reference",
        board_family="am2",
        board_target=profile.target,
        toolbox_state="signed-zynq-reference-model",
        toolbox_routes=(),
        sdcard_state="diagnostic-model-verified-physical-boot-pending",
        sdcard_commands=(
            _S19K_ZYNQ_REFERENCE_EXPORT,
            *_zynq_model_commands(profile.target),
        ),
        artifacts=("QEMU-MODEL.json", "qemu-model-sd.raw",
                   _S19K_DASHED_REFERENCE_NOTE if dashed else
                   "internal development notes"),
        blockers=(
            "The installed model uses the authenticated BHB56902 controller kernel and device tree.",
            "Physical startup, hashing, cooling and OTA remain pending on the selected hashboard.",
        ),
        next_steps=("Build and prepare the exact signed development image with the authenticated Zynq controller inputs.",),
        verdict="signed-reference-cpu-model-only",
        public_install_state="diagnostic-host-file-only",
        install_path_class="Signed model with authenticated shared Zynq controller inputs",
        sd_boot_class="Required-key U-Boot and Cortex-A9 management replay",
        toolbox_install_class="Ordinary-file verification, preparation and DATA-preserving recovery",
        route_kind="host-artifact-only",
        evidence_route_kind="diagnostic-host-artifact",
        proof_ceiling=("Signed BHB56902- development model and authenticated BHB56902 Zynq boot inputs" if dashed else
                       "BHB56902 authenticated Zynq boot inputs and separately verified model topology"),
        evidence_route_host_file_materialization_available=True,
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
        model_hashboard_selectors=(profile.hashboard,),
    )


def _s19k_cvitek_reference_readiness() -> FlashReadinessRow:
    target = s19k_reference.CVITEK_TARGET
    stock_target = cv1835_stock_boot_inputs.S19K_PRO_NOPIC.target
    stock = _cv_stock_input_preview(stock_target, _CV_STOCK_INPUT_SOURCES[stock_target])
    return FlashReadinessRow(
        model="Antminer S19k Pro NoPIC",
        control_board="Cvitek CV1835, BHB56902- development reference",
        board_family="cv1835",
        board_target=target,
        toolbox_state="signed-cvitek-reference-model",
        toolbox_routes=(),
        sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
        sdcard_commands=(stock["export_command"], *cvitek_model_commands(target)),
        artifacts=(*stock["source_artifacts"], "QEMU-MODEL.json", _S19K_DASHED_REFERENCE_NOTE),
        blockers=("Physical startup, hashing, cooling and OTA remain pending on BHB56902-.",),
        next_steps=cvitek_model_commands(target),
        verdict="signed-reference-cpu-model-only",
        public_install_state="diagnostic-host-file-only",
        install_path_class="Signed model with authenticated shared Cvitek controller inputs",
        sd_boot_class="Required-key U-Boot and Cortex-A53 management replay",
        toolbox_install_class="Ordinary-file verification and preparation",
        route_kind="host-artifact-only",
        evidence_route_kind="diagnostic-host-artifact",
        proof_ceiling="Signed BHB56902- development model and authenticated BHB56902 Cvitek boot inputs",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
        model_hashboard_selectors=(s19k_reference.HASHBOARD,),
    )


_S19_PRO_PLUS_HYDRO_MODEL_INPUTS = (
    "--package <signed-model-dir> --receipt-sha256 <independent-receipt-sha256> "
    "--stock-bmu <exact-20230308-stock.bmu> --stock-inputs <verified-stock-inputs-dir>"
)
S19_PRO_PLUS_HYDRO_MODEL_COMMANDS = (
    f"dcent sdcard s19-pro-plus-hydro-model verify {_S19_PRO_PLUS_HYDRO_MODEL_INPUTS}",
    f"dcent sdcard s19-pro-plus-hydro-model prepare {_S19_PRO_PLUS_HYDRO_MODEL_INPUTS} --output <new-model-dir>",
    f"dcent sdcard s19-pro-plus-hydro-model prepare {_S19_PRO_PLUS_HYDRO_MODEL_INPUTS} "
    "--used-card <matching-ordinary-model-card.raw> --output <new-restored-model-dir>",
)


_S23E_MODEL_TARGET = "--board-target am2-s23e-u2h"
_S23E_MODEL_PACKAGE = "--package <model-dir> --receipt-sha256 <independently-retained-receipt-sha256>"
_S23E_STOCK_INPUT_COMMANDS = {
    key: f"dcent sdcard boot-inputs {action} {_S23E_MODEL_TARGET} --stock-bmu <stock.bmu>{directory}"
    for key, action, directory in (
        ("inspect_command", "inspect", ""),
        ("export_command", "export", " --directory <new-input-dir>"),
        ("resume_command", "resume", " --directory <input-dir>"),
        ("verify_command", "verify", " --directory <input-dir>"),
    )
}
S23E_MODEL_PROOF_CEILING = "signed-qemu-loader-kernel-and-model-data-recovery"
S23E_MODEL_COMMANDS = (
    f"dcent sdcard s23e-model verify {_S23E_MODEL_TARGET} {_S23E_MODEL_PACKAGE}",
    f"dcent sdcard s23e-model prepare {_S23E_MODEL_TARGET} {_S23E_MODEL_PACKAGE} --output <new-model-dir>",
    f"dcent sdcard s23e-model recover {_S23E_MODEL_TARGET} --current-base <current-model-dir> "
    "--current-receipt-sha256 <current-receipt-sha256> --used-card <used-model.raw> "
    "--replacement-base <pristine-model-dir> --replacement-receipt-sha256 <replacement-receipt-sha256> "
    "--output <new-model-dir>",
)


def _epic_umc_readiness_row(model: str, hashboards: tuple[str, ...]) -> FlashReadinessRow:
    key = model.removeprefix("Antminer ").lower().replace(" ", "").replace("+", "-plus")
    media_command = "dcent sdcard epic-umc-source-management"
    binding = f"--rail antminer --model {quote(model)} --hashboard <observed-hashboard>"
    pins = "--receipt-sha256 <independent-receipt-digest>"
    source = f"{binding} --directory <verified-bundle> {pins}"
    prepared = f"{binding} --directory <prepared-bundle> {pins}"
    return FlashReadinessRow(
        model=model,
        control_board="ePIC UMC STM32MP153 replacement controller",
        board_family="epic-umc-stm32mp153",
        board_target=f"epic-antminer-umc-{key}",
        toolbox_state="model-bound-sd-preparation",
        toolbox_routes=(),
        sdcard_state="diagnostic-model-verified-physical-boot-pending",
        sdcard_commands=(
            f"{media_command} prepare-autoboot {source} --output <new-directory>",
            f"{media_command} verify-autoboot {prepared}",
            f"{media_command} resume-autoboot {source} --output <existing-directory>",
        ),
        artifacts=("epic-umc-source-autoboot.img", "AUTOBOOT-SD.json", "PREPARATION.json"),
        blockers=(
            "Physical admission, STM32 boot, ASIC routing and cooling need qualification on the exact carrier.",
            "Persistent install and rollback need bench qualification.",
        ),
        next_steps=("Prepare the Standard development SD bundle for the observed hashboard ID.",),
        verdict="diagnostic-model-qualified-physical-boot-pending",
        public_install_state="diagnostic-host-file-only",
        install_path_class="Model-bound development SD image preparation",
        sd_boot_class="Guarded U-Boot and read-only Cortex-A7 management replay",
        toolbox_install_class="Ordinary-file preparation, verification and resume",
        route_kind="host-artifact-only",
        evidence_route_kind="diagnostic-host-artifact",
        proof_ceiling="Model-bound ordinary SD readback and 256 MiB Cortex-A7 QEMU replay",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
        model_hashboard_selectors=hashboards,
    )


def _bmm_stock_input_readiness(model: str, target: str, controller: str, release: str) -> FlashReadinessRow:
    command = f"dcent package bmm-boot-inputs {target}"
    stock = "--stock-archive <published-emmc.tar>"
    prepare = f"dcent sdcard install --board-target {target} --payload <diagnostic.img>"
    return FlashReadinessRow(
        model=model,
        control_board=controller,
        board_family="stm32mp157c",
        board_target=target,
        toolbox_state="diagnostic-image-local-preparation-and-stock-input-export",
        toolbox_routes=(),
        sdcard_state="diagnostic-model-verified-physical-boot-pending",
        sdcard_commands=(
            f"{prepare} --dry-run",
            f"{prepare} --output <new-directory>",
            f"{command} inspect {stock}",
            f"{command} export {stock} --directory <new-directory>",
            f"{command} verify {stock} --directory <existing-directory>",
            f"{command} resume {stock} --directory <existing-directory>",
        ),
        artifacts=(release,),
        blockers=(
            "Controller ROM, removable media, and the physical mining and cooling path require bench qualification.",
            "Persistent installation requires a qualified update and rollback path.",
        ),
        next_steps=("Use the SD installer to verify or copy a qualified model-specific diagnostic image.",),
        verdict="diagnostic-model-qualified-physical-boot-pending",
        public_install_state="diagnostic-host-file-only",
        install_path_class="Model-qualified development image and published boot component export",
        sd_boot_class="U-Boot sandbox handoff and Cortex-A7 Linux boot",
        toolbox_install_class="Ordinary-file diagnostic preparation and boot-input export",
        route_kind="host-artifact-only",
        evidence_route_kind="published-stock-boot-input-export",
        proof_ceiling="Ordinary-file readback and independent offline U-Boot and Linux models",
        evidence_route_host_file_materialization_available=True,
        install_route_available=False,
        customer_writable=False,
        flash_allowed=False,
        mining_claimed=False,
    )


def build_flash_readiness() -> tuple[FlashReadinessRow, ...]:
    """Return the current flash readiness rows for active DCENT_OS lanes.

    The order is intentional: mature S9 first, then requested ESP targets,
    then Antminer lanes by generation/control board. Rows are conservative and
    should not be promoted unless the corresponding support facts, SD tooling,
    and live evidence agree.
    """

    s19j_pro_inputs = _cv_stock_input_preview(CV_S19J_PRO.target, _CV_STOCK_INPUT_SOURCES[CV_S19J_PRO.target])
    s19j_plus_bb = _bb_evidence_profile("am3-bb-s19j-plus")
    pro_sibling_evidence = []
    for model, target in (("Antminer S19j Pro-A", BB_S19J_PRO_A.target),
                          ("Antminer S19j Pro+", BB_S19J_PRO_PLUS_TARGET)):
        profile = _bb_evidence_profile(target)
        pro_sibling_evidence.append(_am3_bb_vendor_evidence_row(
            model=model,
            board_target=target,
            archive=f"knowledge-base/firmware-archive/vnish-farm-2026-05-01/{profile.vnish_archive}",
            image_sha256=profile.vnish_image_sha256,
            boot_bin_sha256=profile.vnish_boot_bin_sha256,
            stock_recovery_held=False,
        ))
    rows = (
        _bmm_stock_input_readiness("Braiins Mini Miner BMM 100", "bmm100", "Braiins ii1 / STM32MP157C", "Braiins OS 26.04 eMMC"),
        _bmm_stock_input_readiness("Braiins Mini Miner BMM 101", "bmm101", "Braiins ii2 / STM32MP157C", "Braiins OS 26.04 and 24.10 factory eMMC"),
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
                "projects/dcentos/output/beta-xil-20260617/DCENTOS_XIL1_S9_beta20260617.tar",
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
                "T9+ physical chain population, GPIO, voltage control, and safe-idle behavior are unwitnessed."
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
        _signed_native_sd_model_row(
            "Antminer S15", "am1-s15", "BM1391",
            routes=_routes("stock-am1-s15-evidence-gap"),
            evidence_commands=_am1_sibling_sd_commands("am1-s15"),
        ),
        _signed_native_sd_model_row(
            "Antminer T15", "am1-t15", "BM1391",
            evidence_commands=_am1_sibling_sd_commands("am1-t15"),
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
            sdcard_commands=(
                "dcent recovery xilinx am2-xil-s17 --json",
                "dcent sdcard install --board-target am2-s17 --payload <signed-development-image> "
                "--release-version 0.10.0 --dry-run",
            ),
            artifacts=(
                "exact S17 vendor kernel/DTB/ramdisk/capsule set",
                "dcentos-am2-s17p-DEVELOPMENT_ONLY.img and matching signature for the shared S17/S17 Pro profile",
            ),
            blockers=(
                "The exact donor enables a package-only host artifact; it grants no runtime, update, or install authority.",
                "Stock S17 remains a named evidence-gap route.",
                "The exact held S17 recovery capsule lacks BOOT.bin/FSBL/U-Boot, so it cannot be materialized as removable recovery media.",
                "No live S17 unit has proven persistent DCENT_OS flash, removable boot, or restore-to-stock.",
            ),
            next_steps=(
                "Validate the exact package-only artifact offline; do not execute it on a miner.",
                "Use dcent recovery xilinx am2-xil-s17 --json for exact no-output evidence analysis.",
                "The signed SD dry run accepts am2-s17 and reports the shared am2-s17p image identity.",
                "Acquire a BM1397 S17 bench unit and independently pin the first-stage loader before removable-media work.",
            ),
            verdict="package-only-recovery-analysis-no-execution",
            public_install_state="package-only-stock-evidence-gap-recovery-analysis",
            install_path_class="Package-only host artifact; no runtime or first install",
            sd_boot_class="Exact recovery members verified; first-stage loader absent",
            toolbox_install_class="No runtime or persistent install authority",
            flash_allowed=False,
            mining_claimed=False,
        ),
        _bm1397_native_sd_model_row(
            "Antminer S17 Pro", "am2-s17p",
            evidence_commands=(
                "dcent sdcard am2-build --board-target am2-s17p --dry-run",
                "dcent sdcard am2-build --board-target am2-s17p --device <sd-device> --accept-lab-media",
            ),
            evidence_artifacts=("Legacy experimental builder output: projects/dcentos/output/dcentos-s17p-sd.img",),
        ),
        _bm1397_native_sd_model_row("Antminer T17", "am2-t17"),
        _xilinx_recovery_only_row(
            model="Antminer T17",
            board_target="am2-xil-t17",
            exact_recovery_profile="am2-xil-t17",
            materializable=False,
        ),
        _signed_native_sd_model_row(
            "Antminer S19", "am2-s19", "BM1398",
            routes=_routes("stock-am2-s19-evidence-gap"),
            evidence_commands=("dcent recovery xilinx am2-xil-s19 --json",),
        ),
        _signed_native_sd_model_row(
            "Antminer S19a", ZYNQ_S19A.target, "BM1398",
            evidence_commands=tuple(_zynq_stock_commands(ZYNQ_S19A.target, ZYNQ_S19A_SOURCE).values()),
            evidence_artifacts=(ZYNQ_S19A_SOURCE,),
        ),
        _signed_native_sd_model_row("Antminer S19+", "am2-s19plus", "BM1398"),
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
                "python projects/dcentos/scripts/build_am2_xilinx_legacy_ramdisk.py --build-target am2-s19pro --rootfs-cpio-gz <buildroot-rootfs.cpio.gz> --output <dcent-am2-s19pro-ramdisk.uimg> --execute",
                "dcent sdcard xilinx-dcent --board-target am2-xil-s19pro --source <exact-pinned-source> --payload-board-target am2-s19pro --ramdisk <dcent-am2-s19pro-ramdisk.uimg> --output <new-dcent.img> --dry-run",
                "dcent sdcard xilinx-dcent --board-target am2-xil-s19pro --source <exact-pinned-source> --payload-board-target am2-s19pro --ramdisk <dcent-am2-s19pro-ramdisk.uimg> --output <new-dcent.img> --observed-hardware-target <independently-observed-exact-target> --accept-experimental-xilinx-media",
                "dcent recovery xilinx am2-xil-s19pro --json",
            ),
            artifacts=("projects/dcentos/output/dcentos-s19pro-sd.img",),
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
            model="Antminer S19 Pro",
            control_board="BeagleBone AM335x / BBCtrl_BHB42XXX",
            board_family="am3-bb",
            board_target=BB_S19_PRO.target,
            toolbox_state="authenticated-bbctrl-stock-merge-boot-inputs",
            toolbox_routes=(),
            sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
            sdcard_commands=(),
            artifacts=(),
            blockers=("Physical BBCtrl boot, recovery, hashing and cooling require the exact controller.",),
            next_steps=(),
            verdict="authenticated-stock-boot-inputs",
            install_route_available=False,
            customer_writable=False,
            flash_allowed=False,
            mining_claimed=False,
            sd_boot_class="Exact board SD boot unqualified",
            toolbox_install_class="Ordinary-file stock role export",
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
                "python projects/dcentos/scripts/build_am2_xilinx_legacy_ramdisk.py --build-target am2-s19j --rootfs-cpio-gz <buildroot-rootfs.cpio.gz> --output <dcent-am2-s19j-ramdisk.uimg> --execute",
                "dcent sdcard xilinx-dcent --board-target am2-xil-s19jpro --source <exact-pinned-source> --payload-board-target am2-s19j --ramdisk <dcent-am2-s19j-ramdisk.uimg> --output <new-dcent.img> --dry-run",
                "dcent sdcard xilinx-dcent --board-target am2-xil-s19jpro --source <exact-pinned-source> --payload-board-target am2-s19j --ramdisk <dcent-am2-s19j-ramdisk.uimg> --output <new-dcent.img> --observed-hardware-target <independently-observed-exact-target> --accept-experimental-xilinx-media",
                "bash projects/dcentos/scripts/stage_am2_sd_artifacts.sh --artifacts-dir <boot-feed>",
                "bash projects/dcentos/scripts/build_am2_s19jpro_sd_disk_image.sh --payload-tar <XIL3.tar> --artifacts <dir>",
                "bash projects/dcentos/scripts/package_am2_sd_release.sh --image <complete.img> --label <slug> --require-complete",
                "releases/am2-sd/am2-s19jpro-sd-recovery-lab-complete/ (host-built legacy bundle; release signature is not target boot-chain trust)",
                "dcent recovery xilinx am2-xil-s19jpro --json",
            ),
            artifacts=(
                "projects/dcentos/output/beta-xil-20260617/DCENTOS_XIL3_S19jPro_beta20260617.tar",
                "projects/dcentos/releases/am2-sd/am2-s19jpro-sd-recovery-lab-complete/dcentos-am2-s19jpro-sd-recovery-lab-complete.img",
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
        FlashReadinessRow(
            model="Antminer S19j Pro",
            control_board="Xilinx Zynq-7007 retail PIC",
            board_family="am2",
            board_target=ZYNQ_S19J_PRO_PIC.target,
            toolbox_state="authenticated-stock-input-export",
            toolbox_routes=(),
            sdcard_state="stock-input-export-only",
            sdcard_commands=tuple(_zynq_stock_commands(ZYNQ_S19J_PRO_PIC.target, ZYNQ_S19J_PRO_PIC_SOURCE).values()),
            artifacts=(ZYNQ_S19J_PRO_PIC_SOURCE,
                       "internal development notes"),
            blockers=("Physical PIC population, resident-loader admission, SD boot, hashing and cooling remain pending.",),
            next_steps=("Export the exact authenticated PIC Zynq boot inputs from the December 2022 Bitmain merge.",),
            verdict="authenticated-stock-inputs-only",
            public_install_state="development-input-export-only",
            install_path_class="Authenticated retail stock boot inputs",
            sd_boot_class="Physical boot pending",
            toolbox_install_class="Ordinary-file stock input export",
            evidence_route_kind="authenticated-stock-input-export",
            proof_ceiling="independently-verified-ordinary-host-inputs",
            evidence_route_host_file_materialization_available=True,
            install_route_available=False,
            customer_writable=False,
            flash_allowed=False,
            mining_claimed=False,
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
        _signed_native_sd_model_row("Antminer T19", "am2-t19", "BM1398"),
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
        _am3_bb_vendor_evidence_row(
            model="Antminer S19j+",
            board_target=s19j_plus_bb.target,
            archive=f"knowledge-base/firmware-archive/vnish-farm-2026-05-01/{s19j_plus_bb.vnish_archive}",
            image_sha256=s19j_plus_bb.vnish_image_sha256,
            boot_bin_sha256=s19j_plus_bb.vnish_boot_bin_sha256,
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
                "dcent sdcard install --board-target am3-bb-s19jpro --payload <bbctrl-development.img> --dry-run",
                "dcent sdcard install --board-target am3-bb-s19jpro --payload <bbctrl-development.img> --output <new-directory>",
                "dcent sdcard am3-bb-validate projects/dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar",
                "dcent sdcard install --board-target am3-bb-s19jpro --payload projects/dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar --dry-run",
                "dcent sdcard install --board-target am3-bb-s19jpro --payload projects/dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar --accept-lab-only-external-media",
                "dcent sdcard install --board-target am3-bb-s19jpro --payload projects/dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar --accept-lab-only-external-media --device <sd-device>",
                "dcent package am3-bb-evidence am3-bb-s19jpro --corpus-root <dcent-projects-root> --json",
                "dcent package am3-bb-evidence am3-bb-s19jpro --corpus-root <dcent-projects-root> --vendor-image-output <new-vendor.img> --accept-vendor-artifact --json",
            ),
            artifacts=(
                "projects/dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar",
                # PROVEN VNish-bootbin SD image (build_am3_bb_sd_vnish_bootbin_image.sh).
                # NOT the resident-uboot.img — that chain boot-looped lab unit (W24-SD-1).
                "projects/dcentos/buildroot/output/images/sd_card_am3_bb_s19jpro/dcentos-am3-bb-s19jpro-vnish-bootbin.img",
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
        _amlogic_package_readiness_row(
            model="Antminer S19j Pro",
            board_target="amlogic-s19j",
            package_target="am3-s19jpro-aml",
            route_ids=(
                "vnish-amlogic-s19j-evidence-gap",
                "vnish-amlogic-stock-evidence-gap",
            ),
            install_authorized=False,
            native_image="dcentos-amlogic-s19jpro-aml.bin",
        ),
        FlashReadinessRow(
            model="Antminer S19j Pro",
            control_board="Cvitek CV1835",
            board_family="cv1835",
            board_target=CV_S19J_PRO.target,
            toolbox_state="candidate-plus-external-janitor-experimental",
            toolbox_routes=(),
            sdcard_state=SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED,
            sdcard_commands=(),
            source_inspection_commands=tuple(s19j_pro_inputs[key] for key in (
                "plan_command", "export_command", "resume_command", "verify_command",
            )),
            artifacts=(
                "dcentos-offline-analysis-cv1835-s19jpro.tar",
                "operator-built cv1835-s19jpro runtime candidate bundle",
                S19J_PRO_SOURCE,
            ),
            blockers=(
                "First-party cold SD install on S19j Pro needs exact BootROM and resident-loader evidence. "
                "The separate S19k Pro diagnostic model covers its own board profile.",
                "dcent cv1835-runtime can prepare, plan, stage, and roll back verified candidate bytes only on the exact already-open S19j Pro/AnthillOS 1.2.6 tuple.",
                "dcent cv1835-runtime reinject can run one explicit, hash-pinned vendor-overlay helper and verify the exact postcondition after a pinned reconnect; it is not an automatic local hook.",
                "The one-shot helper may start the vendor miner but never starts the staged DCENT candidate, installs a local boot hook, or writes raw boot/storage.",
                "Persistent eMMC update and stock recovery are NOT_IMPLEMENTED in the generated enablement policy.",
            ),
            next_steps=(
                "Run dcent cv1835-runtime prepare and plan first; stage/rollback default to no contact and require every explicit target-bound authorization gate.",
                "Run dcent cv1835-runtime reinject without --execute for the no-contact external-janitor plan and exact confirmation token.",
                "Hardware-witness candidate staging, rollback, one real power-cycle reinjection, safe DCENT runtime start, recovery, and mining before broadening the tuple or proof claim.",
                s19j_pro_inputs["plan_command"],
            ),
            verdict="experimental-candidate-and-vendor-reinjection",
            public_install_state="candidate-plus-external-janitor-experimental",
            install_path_class="Experimental candidate + one-shot vendor reinjection; not an OS install",
            sd_boot_class="Exact board SD boot unqualified",
            toolbox_install_class="Candidate staging/rollback + vendor reinjection; no DCENT start or local boot hook",
            evidence_route_kind="authenticated-stock-input-export",
            evidence_route_host_file_materialization_available=True,
            proof_ceiling=s19j_pro_inputs["proof_ceiling"],
        ),
        _cv_stock_input_readiness_row("Antminer S19j Pro-A", CV_S19J_PRO_A.target),
        _cv_stock_input_readiness_row("Antminer S19", CV_S19_FAMILY.target),
        *(_cv1835_s19_series_model_row(target) for target in S19_SERIES_RUNTIME_PROFILES),
        _amlogic_package_readiness_row(
            model="Antminer S19j Pro-A",
            board_target="am3-s19jproa",
            package_target="am3-s19jproa",
            install_authorized=False,
        ),
        _amlogic_package_readiness_row(
            model="Antminer S19 XP",
            board_target="amlogic-s19xp",
            package_target="am3-s19xp",
            route_ids=("stock-amlogic-s19xp-evidence-gap",),
            install_authorized=False,
        ),
        _s19_amlogic_management_readiness_row(
            "Antminer S19 XP+", S19_XP_PLUS_MANAGEMENT_TARGET, "s19-xp-plus-air-amlogic-management-model",
            "Physical boot, stock recovery, hashing, and cooling require exact S19 XP+ air evidence.",
        ),
        _xp_plus_fit_model_readiness(XP_PLUS_XILINX.target, "am2", "Xilinx Zynq CPU model"),
        _xp_plus_fit_model_readiness(XP_PLUS_CVITEK.target, "cv1835", "Cvitek-labelled Cortex-A53 CPU model"),
        _s19_classic_fit_model_readiness(),
        _s19_amlogic_management_readiness_row(
            "Antminer S19 (88)", S19_88_MANAGEMENT_TARGET, "s19-88-amlogic-management-model",
            "Exact Amlogic stock admission, physical boot, recovery, hashing, and cooling remain unverified.",
        ),
        _s19_amlogic_management_readiness_row(
            "Antminer S19 (126)", S19_126_MANAGEMENT_TARGET, "s19-126-amlogic-management-model",
            "Exact Amlogic stock admission, physical boot, recovery, hashing, and cooling remain unverified.",
        ),
        _s19_amlogic_management_readiness_row(
            "Antminer S19j+", S19J_PLUS_MANAGEMENT_TARGET, "s19j-plus-amlogic-management-model",
            "Exact Amlogic stock admission, physical boot, recovery, hashing, and cooling remain unverified.",
        ),
        _s19_amlogic_management_readiness_row(
            "Antminer S19 Pro", S19_PRO_AMLOGIC_MANAGEMENT_TARGET, "s19-pro-amlogic-management-model",
            "The exact controller revision and physical installation remain unqualified.",
        ),
        _amlogic_package_readiness_row(
            model="Antminer S19j XP",
            board_target="amlogic-s19jxp",
            package_target="am3-s19jxp",
            route_ids=("stock-amlogic-s19jxp-evidence-gap",),
            install_authorized=False,
        ),
        _cv_stock_input_readiness_row("Antminer S19j XP", CV_S19J_XP.target),
        _s19j_xp_zynq_reference_readiness(),
        _s19j_xp_cvitek_reference_readiness(),
        _cv_stock_input_readiness_row("Antminer S19 Pro", CV_S19_PRO.target),
        _cvitek_u3_development_model_row(),
        _cv_stock_input_readiness_row("Antminer S19j Pro+", CV_S19J_PRO_PLUS.target),
        *(_cv_stock_input_readiness_row(model, target) for target, model in _CV_NOPIC_MODELS.items()),
        _amlogic_package_readiness_row(
            model="Antminer S19j Pro+",
            board_target="amlogic-s19jproplus",
            package_target="am3-s19jproplus",
            route_ids=("amlogic-s19jproplus-stock-rootfs_window_lab",),
            install_authorized=True,
            native_image="dcentos-amlogic-s19jproplus.bin",
        ),
        _cv_stock_input_readiness_row(
            "Antminer S19 XP", cv1835_stock_boot_inputs.S19_XP.target,
            related=_cv1835_variant_evidence_row(
                model="Antminer S19 XP", board_target=cv1835_stock_boot_inputs.S19_XP.target,
                exact_held_components=True,
            ),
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
            artifacts=("projects/dcentos/output/dcentos-sysupgrade-am3-s19kpro.tar",),
            blockers=(
                "Custom DCENT_OS S19k SD boot remains unqualified. The exact named source pair "
                "can be prepared as five ordinary host input files with dcent recovery "
                "amlogic-vendor --vendor-source; this does not create a bootable card or "
                "qualify vendor recovery choreography on a unit.",
                "Lab tryable beta — not customer install / not stock. customer_writable=false; flash_allowed=false on Track1 and customer Track2.",
                "The live S19k Pro lane is AML/BM1366 NoPic (NOT S21 BM1368). Persistent flash is denied/not implemented.",
                "Stock Track2 is planner/evidence-only with no bound install method and is NOT customer stock_go.",
                "No supported DCENT_OS SD-card image path exists for stock AMLCtrl S19k Pro.",
            ),
            next_steps=(
                "dcent recovery amlogic-vendor --source <stock-recovery.zip> --vendor-source <s19k-source.zip> "
                "--output <new-directory> --execute",
                "Verify the prepared files independently with the same recovery command and --readback in place of --execute.",
                "Track1 (braiins-ssh-tmp → braiinsos-amlogic-s19k-runtime): tryable_beta host-helper "
                "scripts/dcentrald_s19k_tmp_deploy.sh — host-key SSH, scp -O, armhf /tmp; never password dry-run ready.",
                "Track2 (stock-bitmain-first-install → amlogic-s19k-stock-rootfs_window_lab): evidence-only; no writer is bound.",
                "Track1 identity is a fresh live v2 tuple; TOML/package identity cannot replace it and /etc is not rewritten.",
                "Do not promote the am3-s19k artifact to persistent flash without cold-boot and rollback proof.",
            ),
            verdict="lab-only",
            public_install_state="lab-only-not-customer-ready",
            evidence_route_kind="exact-two-source-recovery-input-preparation",
            proof_ceiling="independently-verified-ordinary-host-inputs",
            evidence_route_host_file_materialization_available=True,
            install_route_available=False,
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
                "projects/dcentos/output/dcentos-sysupgrade-am3-s21.tar",
                "projects/dcentos/output/dcentos-amlogic-s21.bin",
            ),
            blockers=(
                "The signed S21 management-image check qualifies source files only, not an S21 board or custom boot. Physical SD boot is pending.",
                "Rootfs-window lab requires root SSH, exact restore-verified backup, readback verification, and physical recovery plan.",
            ),
            next_steps=(
                "Keep the detached .img.sig beside the original S21 management image and run "
                "dcent sdcard install --board-target am3-s21 --payload <image.img> --dry-run.",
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
        _dated_amlogic_stock_readiness_row("Antminer S21 Pro+", S21_PRO_PLUS_TARGET),
        _dated_amlogic_stock_readiness_row("Antminer S21++", S21_PLUS_PLUS_TARGET),
        _s21_management_readiness_row(
            "Antminer S21+", S21_PLUS_PROFILE.target, "s21-plus-air-amlogic-management-model",
        ),
        _s21_management_readiness_row(
            "Antminer S21 Immersion", S21_IMM_TARGET, "s21-immersion-amlogic-management-model",
        ),
        _s21_management_readiness_row(
            "Antminer S21 XP Immersion", S21_XP_IMM_PROFILE.target, "s21-xp-immersion-amlogic-management-model",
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
        replace(
            _signed_zynq_stock_model_readiness_row(
                "Antminer S21 Hydro", "Xilinx Zynq (HHB68XXX stock subtype)",
                "am2-s21-hydro", "FR-1.20(260224-S21 Hyd.).bmu",
                evidence_artifacts=(
                    "Antminer-S21-Hyd.-release-202405191051.bmu",
                    "internal development notes",
                ),
            ),
            sdcard_commands=(
                "dcent sdcard boot-inputs inspect --board-target am2-s21-hydro --stock-bmu <stock.bmu>",
                "dcent sdcard boot-inputs export --board-target am2-s21-hydro --stock-bmu <stock.bmu> --directory <new-input-dir>",
                "dcent sdcard boot-inputs verify --board-target am2-s21-hydro --stock-bmu <stock.bmu> --directory <input-dir>",
            ),
        ),
        _s23_amlogic_stock_readiness_row(
            "Antminer S23 Hydro", "amlogic-s23", "FR-1.29(260819-S23 Hyd.).bmu",
        ),
        _s23_amlogic_stock_readiness_row(
            "Antminer U3S23H", "amlogic-u3s23h", "FR-1.38(260817-U3S23H).bmu",
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S19 Pro Hydro", "Xilinx Zynq HHB426X2",
            "am2-s19pro-hydro", "Antminer-S19Pro-Hydro-release-202402021734.bmu",
            evidence_artifacts=("Antminer-S19Pro-Hydro-release-202303081529.bmu",),
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S19 Pro+ Hydro", "Xilinx Zynq (HHB42XXX stock subtype)",
            "am2-s19pro-plus-hydro", "Antminer-S19Pro+-Hydro-release-202303081530.bmu",
            evidence_commands=S19_PRO_PLUS_HYDRO_MODEL_COMMANDS,
            evidence_artifacts=(
                "internal development notes",
                "internal development notes",
            ),
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S19 XP Hydro", "Xilinx Zynq (HHB56XXX stock subtype)",
            "am2-s19xp-hydro", "Antminer-S19-XP-Hyd.-merge-release-20240924062054.bmu",
            evidence_artifacts=(
                "Antminer-S19-XP-Hyd.-merge-release-20230908041025.bmu",
                "internal development notes",
                "internal development notes",
            ),
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S19 XP+ Hydro", "Xilinx Zynq HHB68XXX (FR-1.27 stock bundle)",
            "am2-s19xp-plus-hydro", "FR-1.27(251009-S19 XP+ Hyd.).bmu",
        ),
        _cv_stock_input_readiness_row("Antminer S19 XP Hydro", CV_S19_XP_HYDRO.target),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S19e XP Hydro", "Xilinx Zynq (HHB56XXX stock subtype)",
            "am2-s19exp-hydro", "Antminer-S19e-XP-Hyd.-release-202406241812.bmu",
            evidence_artifacts=(
                "internal development notes",
            ),
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer T19 Pro Hydro", "Xilinx Zynq (HHB56XXX stock subtype)",
            "am2-t19pro-hydro", "Antminer-T19-Pro-Hyd.-release-202404171359.bmu",
            evidence_artifacts=(
                "internal development notes",
            ),
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer T19 Hydro", "Xilinx Zynq HHB28602",
            "am2-t19-hydro", "Antminer-T19-Hydro-release-202212121629.bmu",
            evidence_artifacts=(
                "internal development notes",
            ),
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S19 Hydro", "Xilinx Zynq HHB28601",
            "am2-s19-hydro", "Antminer-S19-Hydro-release-202212170935.bmu",
            evidence_artifacts=(
                "internal development notes",
            ),
        ),
        replace(
            _signed_zynq_stock_model_readiness_row(
                "Antminer S19a Pro", "Xilinx Zynq BHB28501",
                ZYNQ_S19A_PRO.target, ZYNQ_S19A_PRO_SOURCE,
                evidence_artifacts=(
                    "internal development notes",
                ),
            ),
            sdcard_commands=(
                *_zynq_stock_commands(ZYNQ_S19A_PRO.target, ZYNQ_S19A_PRO_SOURCE).values(),
                "dcent sdcard boot-inputs inspect --board-target am2-s19apro --stock-bmu <stock.bmu>",
                "dcent sdcard boot-inputs export --board-target am2-s19apro --stock-bmu <stock.bmu> --directory <new-input-dir>",
                "dcent sdcard boot-inputs verify --board-target am2-s19apro --stock-bmu <stock.bmu> --directory <input-dir>",
            ),
        ),
        FlashReadinessRow(
            model="Antminer S19 (88)",
            control_board="Xilinx Zynq BHB42801",
            board_family="am2",
            board_target="am2-s19-88",
            toolbox_state="authenticated-stock-input-export",
            toolbox_routes=(),
            sdcard_state="stock-input-export-only",
            sdcard_commands=(
                "dcent sdcard install --board-target am2-s19-88 --payload <stock.bmu> --dry-run",
                "dcent sdcard install --board-target am2-s19-88 --payload <stock.bmu> --output <new-input-dir>",
                "dcent sdcard boot-inputs verify --board-target am2-s19-88 --stock-bmu <stock.bmu> --directory <input-dir>",
                "dcent sdcard boot-inputs resume --board-target am2-s19-88 --stock-bmu <stock.bmu> --directory <input-dir>",
            ),
            artifacts=(
                "Antminer-S19-merge-release-20221227070716.bmu",
                "internal development notes",
            ),
            blockers=("Physical SD boot, resident loader admission, hashing and cooling remain pending.",),
            next_steps=("Export the authenticated BHB42801 boot files from the exact original stock merge.",),
            verdict="authenticated-stock-inputs-only",
            public_install_state="development-input-export-only",
            install_path_class="Authenticated stock boot inputs",
            sd_boot_class="Physical boot pending",
            toolbox_install_class="Ordinary-file stock input export",
            evidence_route_kind="authenticated-stock-input-export",
            proof_ceiling="independently-verified-ordinary-host-inputs",
            evidence_route_host_file_materialization_available=True,
            install_route_available=False,
            customer_writable=False,
            flash_allowed=False,
            mining_claimed=False,
        ),
        FlashReadinessRow(
            model="Antminer S19i",
            control_board="Xilinx Zynq NBS2003",
            board_family="am2",
            board_target="am2-s19i",
            toolbox_state="authenticated-stock-input-export",
            toolbox_routes=(),
            sdcard_state="stock-input-export-only",
            sdcard_commands=(
                "dcent sdcard boot-inputs inspect --board-target am2-s19i --stock-bmu <stock.bmu>",
                "dcent sdcard boot-inputs export --board-target am2-s19i --stock-bmu <stock.bmu> --directory <new-input-dir>",
                "dcent sdcard boot-inputs verify --board-target am2-s19i --stock-bmu <stock.bmu> --directory <input-dir>",
            ),
            artifacts=(
                "ANTMINER-S19i-release-202104272304.bmu",
                "internal development notes",
            ),
            blockers=("Physical SD boot, resident loader admission, hashing and cooling remain pending.",),
            next_steps=("Verify the original S19i BMU and read back the exact exported boot files.",),
            verdict="authenticated-stock-inputs-only",
            public_install_state="development-input-export-only",
            install_path_class="Authenticated stock boot inputs",
            sd_boot_class="Physical boot pending",
            toolbox_install_class="Ordinary-file stock input export",
            evidence_route_kind="authenticated-stock-input-export",
            proof_ceiling="independently-verified-ordinary-host-inputs",
            evidence_route_host_file_materialization_available=True,
            install_route_available=False,
            customer_writable=False,
            flash_allowed=False,
            mining_claimed=False,
        ),
        *(_signed_zynq_stock_model_readiness_row(
            _S19_NOPIC_SOURCES[profile.target][0],
            f"Xilinx Zynq ({', '.join(profile.nopic_variant.hashboard_ids)})",
            profile.target, _S19_NOPIC_SOURCES[profile.target][1],
            evidence_commands=_zynq_model_commands(profile.target),
            evidence_artifacts=("internal development notes",),
        ) for profile in S19_NOPIC_STOCK_INPUTS),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S21 XP Hydro", "Xilinx Zynq (HHB70XXX stock subtype)",
            "am2-s21xp-hydro", "FR-1.70(260108-S21 XP Hyd.).bmu",
            evidence_artifacts=(
                "Antminer-S21-XP-Hyd.-release-202410111643.bmu",
                "internal development notes",
            ),
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S21+ Hydro", "Xilinx Zynq (H6HB70701 stock selector)",
            "am2-s21plus-hydro", "FR-1.23(251024-S21+ Hyd.).bmu",
            evidence_artifacts=(
                "FR-1.135(261111-S21+ Hyd.).bmu",
                "Antminer-S21+-Hyd.-merge-release-20250219073020.bmu",
                "internal development notes",
                "internal development notes",
            ),
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S21 XP Hydro HV", "Xilinx Zynq (H6HB70502, original APW11G0)",
            "am2-s21xp-hydro-hv", "FR-1.70(260108-S21 XP Hyd.).bmu",
            evidence_commands=_S21_HV_MODEL_COMMANDS["am2-s21xp-hydro-hv"],
            evidence_artifacts=("internal development notes",),
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer S21+ Hydro HV", "Xilinx Zynq (H6HB70704, original APW11G0)",
            "am2-s21plus-hydro-hv", "FR-1.135(261111-S21+ Hyd.).bmu",
            evidence_commands=_S21_HV_MODEL_COMMANDS["am2-s21plus-hydro-hv"],
            evidence_artifacts=(
                "FR-1.23(251024-S21+ Hyd.).bmu",
                "internal development notes",
            ),
        ),
        _cv_stock_input_readiness_row("Antminer S21+ Hydro", CV_S21_PLUS_HYDRO.target),
        replace(
            _signed_zynq_stock_model_readiness_row(
                "Antminer S21e Hydro", "Xilinx Zynq (HHB70801 stock selector)",
                S21E_HYDRO.target, "FR-1.42(251016-S21e Hyd.).bmu",
                evidence_commands=_S21E_ZYNQ_MODEL_COMMANDS,
                evidence_artifacts=(
                    "internal development notes",
                ),
            ),
            sdcard_state="stock-input-export-and-signed-qemu-model-media",
            toolbox_install_class="Ordinary-file stock input export and signed model media recovery",
        ),
        _signed_zynq_stock_model_readiness_row(
            "Antminer U3S21EXPH", "Xilinx Zynq U3 (FR-1.76 stock bundle)",
            "am2-u3s21exph", "FR-1.76(260202-U3S21EXPH).bmu",
        ),
        FlashReadinessRow(
            model="Antminer S23e U2H",
            control_board="Xilinx Zynq U2H (FR-1.8 stock bundle)",
            board_family="am2",
            board_target="am2-s23e-u2h",
            toolbox_state="authenticated-stock-input-export",
            toolbox_routes=(),
            sdcard_state="stock-input-export-and-signed-qemu-model-media",
            sdcard_commands=(
                "dcent sdcard install --board-target am2-s23e-u2h --payload <stock.bmu> --dry-run",
                "dcent sdcard install --board-target am2-s23e-u2h --payload <stock.bmu> --output <new-input-dir>",
                *S23E_MODEL_COMMANDS,
                *_S23E_STOCK_INPUT_COMMANDS.values(),
            ),
            artifacts=("FR-1.8(260921-S23e-U2H).bmu",),
            blockers=(
                "The development model uses its own signed FIT and QEMU loader. "
                "Resident-loader admission, physical SD boot, hashing and cooling are pending.",
            ),
            next_steps=(
                "Export the authenticated stock kernel and DTB to a new ordinary directory.",
                "Verify, copy or recover signed ordinary development media with dcent sdcard s23e-model.",
            ),
            verdict="idle-cpu-model-only",
            public_install_state="development-input-export-only",
            install_path_class="Authenticated model inputs and first-party development runtime",
            sd_boot_class="Signed U-Boot and kernel in QEMU; physical boot pending",
            toolbox_install_class="Ordinary-file stock input export and signed model media recovery",
            evidence_route_kind="authenticated-stock-input-export",
            proof_ceiling=S23E_MODEL_PROOF_CEILING,
            evidence_route_host_file_materialization_available=True,
            install_route_available=False,
            customer_writable=False,
            flash_allowed=False,
            mining_claimed=False,
        ),
        FlashReadinessRow(
            model="Antminer S19j Pro (BCB100 control board)",
            control_board="Braiins BCB100 / STM32MP157",
            board_family="bcb100",
            board_target="bcb100-s19jpro",
            toolbox_state="qualified-diagnostic-image-local-preparation",
            # The diagnostic copy is independent of the generated install policy.
            toolbox_routes=(),
            sdcard_state="diagnostic-model-verified-physical-boot-pending",
            sdcard_commands=(
                "dcent sdcard install --board-target bcb100-s19jpro --payload <bcb100-diagnostic.img> --dry-run",
                "dcent sdcard install --board-target bcb100-s19jpro --payload <bcb100-diagnostic.img> --output <new-directory>",
                "dcent package bcb100-evidence --corpus-root <dcent-projects-root> --json",
            ),
            artifacts=(),
            blockers=(
                "Physical ROM selection, TF-A, DDR, and STM32 MMC operation remain open on both board revisions.",
                "The generated policy keeps persistent installation and block-device writes disabled.",
                "A field-safe eMMC upgrade and rollback transaction still needs validation.",
            ),
            next_steps=(
                "Use the SD installer dry run to identify the qualified image revision and full SHA-256.",
                "Use --output to prepare an ordinary SD image with complete readback.",
                "Use the BCB100 package inspector for the published eMMC boot component reference.",
            ),
            verdict="diagnostic-model-qualified-physical-boot-pending",
            public_install_state="diagnostic-host-file-only",
            install_path_class="Qualified default and P03 A1.2 development images",
            sd_boot_class="U-Boot sandbox handoff and direct Cortex-A7 Linux boot",
            toolbox_install_class="Ordinary-file verification and preparation",
            route_kind="host-artifact-only",
            evidence_route_kind="diagnostic-host-artifact",
            proof_ceiling="Exact image replay and ordinary-file readback only",
            evidence_route_host_file_materialization_available=True,
            install_route_available=False,
            customer_writable=False,
            flash_allowed=False,
            mining_claimed=False,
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
        else _xilinx_held_media_readiness_row(profile)
        for profile in held_xilinx_media_profiles()
    )
    reference_model_rows = tuple(_bb_reference_model_readiness(target) for target in BB_REFERENCE_MODELS)
    bb_nopic_stock_rows = tuple(_bb_merged_stock_readiness(target, model)
                                for target, model in BB_S19_NOPIC_STOCK_MODELS.items())
    bb_s19j_pro_pic_stock = _bb_merged_stock_readiness(BB_S19J_PRO_PIC.target, "Antminer S19j Pro")
    result = tuple(
        _with_bb_stock_inputs(row) if row.board_target in BB_STOCK_BOOT_INPUT_TARGETS else row
        for row in (*rows, *pro_sibling_evidence, *reference_model_rows, bb_s19j_pro_pic_stock, *bb_nopic_stock_rows, *held_rows)
    )
    aml_stock_rows = tuple(_amlogic_s19_stock_readiness(target, model)
                           for target, model in amlogic_s19_stock_boot_inputs.STOCK_ONLY_MODELS.items())
    aml_s19j_pro_models = tuple(_s19j_pro_nopic_amlogic_model_readiness(profile)
                               for profile in S19J_PRO_NOPIC_AMLOGIC_MEDIA)
    epic_umc_rows = tuple(_epic_umc_readiness_row(model, hashboards)
                          for model, hashboards in source_autoboot_models().items())
    s19k_zynq_models = tuple(_s19k_zynq_reference_readiness(profile) for profile in S19K_ZYNQ_REFERENCES.values())
    t21_models = tuple(_t21_reference_readiness(target) for target in (t21_reference.ZYNQ_TARGET, t21_reference.CVITEK_TARGET))
    aml_stock_targets = (*amlogic_s19_stock_boot_inputs.PROFILES, "amlogic-t21")
    t21_stock_targets = (ZYNQ_T21.target, cv1835_stock_boot_inputs.T21.target)
    assembled = (
        _with_amlogic_s19_stock_inputs(row) if row.board_target in aml_stock_targets else
        _with_t21_stock_inputs(row) if row.board_target in t21_stock_targets else row
        for row in (*result, *aml_stock_rows, *aml_s19j_pro_models, *epic_umc_rows, *s19k_zynq_models, _s19k_cvitek_reference_readiness(),
                    *t21_models)
    )
    return tuple(_scope_amlogic_sd_guidance(row) if row.board_family == "amlogic" else row
                 for row in assembled)


def _scope_amlogic_sd_guidance(row: FlashReadinessRow) -> FlashReadinessRow:
    # These rows expose host commands for named stock inputs and CPU models.
    # The catalog contains no Amlogic native SD install command.
    note = (
        "Custom SD boot is unqualified. For a supported stock source, "
        "dcent recovery amlogic-vendor --vendor-source prepares ordinary host files."
    )
    blockers = row.blockers if any("dcent recovery amlogic-vendor --vendor-source" in item
                                    for item in row.blockers) else (*row.blockers, note)
    return replace(row, sdcard_commands=(), source_inspection_commands=row.sdcard_commands,
                   blockers=blockers)


def stock_boot_input_preview(
    board_target: str, *, rows: Optional[Iterable[FlashReadinessRow]] = None,
) -> Optional[StockBootInputPreview]:
    """Find the exact ordinary-file stock route independently of device permissions."""
    if board_target in BB_STOCK_BOOT_INPUT_TARGETS:
        return _bb_stock_input_preview(board_target)
    if board_target in amlogic_s19_stock_boot_inputs.PROFILES or board_target == "amlogic-t21":
        return _amlogic_s19_stock_input_preview(board_target)
    if board_target == ZYNQ_T21.target:
        return _t21_zynq_stock_input_preview()
    if board_target in (t21_reference.ZYNQ_TARGET, t21_reference.CVITEK_TARGET):
        return _t21_reference_preview(board_target)
    if board_target == s19j_xp_reference.TARGET:
        return _s19j_xp_zynq_reference_preview()
    if board_target == s19k_reference.ZYNQ_TARGET:
        source = "am2-s19kpro-bhb56902"
        preview = stock_boot_input_preview(source)
        preview.pop("stock_hashboard_selectors")
        return {**preview, "board_target": board_target, "controller_input_target": source,
                "export_command": _S19K_ZYNQ_REFERENCE_EXPORT, "model_commands": list(_zynq_model_commands(board_target))}
    if board_target == s19k_reference.CVITEK_TARGET:
        source = cv1835_stock_boot_inputs.S19K_PRO_NOPIC.target
        preview = _cv_stock_input_preview(source, _CV_STOCK_INPUT_SOURCES[source])
        preview.pop("stock_hashboard_selectors")
        return {**preview, "board_target": board_target, "controller_input_target": source,
                "model_commands": list(cvitek_model_commands(board_target))}
    if board_target == S19J_XP_DASHED_TARGET:
        preview = _cv_stock_input_preview(CV_S19J_XP.target, (S19J_XP_SOURCE,))
        preview.pop("stock_hashboard_selectors")
        return {**preview, "board_target": board_target, "controller_input_target": CV_S19J_XP.target,
                "model_commands": list(cvitek_model_commands(board_target))}
    if board_target in _CV_STOCK_INPUT_SOURCES:
        return _cv_stock_input_preview(board_target, _CV_STOCK_INPUT_SOURCES[board_target])
    if stock_source := _ZYNQ_STOCK_SOURCES.get(board_target):
        return {
            "board_target": board_target, "source_artifacts": [stock_source],
            "proof_ceiling": "Independently rooted stock roles; resident-loader admission and physical SD boot are unverified.",
            "stock_hashboard_selectors": list(_hydro_stock_hashboard_selectors(board_target)),
            **_zynq_stock_commands(board_target, stock_source),
        }
    if not board_target.startswith("am2-"):
        return None
    for row in build_flash_readiness() if rows is None else rows:
        if (row.board_target == board_target
                and row.evidence_route_kind == "authenticated-stock-input-export"
                and row.evidence_route_host_file_materialization_available and row.sdcard_commands):
            sources = [name for name in row.artifacts if name.endswith(".bmu")]
            if sources:
                commands = _S23E_STOCK_INPUT_COMMANDS if board_target == "am2-s23e-u2h" else {}
                variant = _S21_HYDRO_HV.get(board_target)
                identity = ({"stock_hashboard_selector": variant.selector,
                             "original_psu_from_publisher": variant.hydro_variant.original_psu_from_publisher}
                            if variant else {})
                if nopic := _S19_NOPIC.get(board_target):
                    identity = {"stock_hashboard_selectors": list(nopic.nopic_variant.hashboard_ids),
                                "original_psu_from_publisher": nopic.nopic_variant.original_psu_from_publisher,
                                "model_commands": list(_zynq_model_commands(board_target))}
                if board_target == S21E_HYDRO.target:
                    identity["model_commands"] = list(_S21E_ZYNQ_MODEL_COMMANDS)
                if board_target == _H6_ZYNQ_TARGET:
                    identity["model_commands"] = list(_H6_ZYNQ_MODEL_COMMANDS)
                if board_target in _S21_HV_MODEL_COMMANDS:
                    identity["model_commands"] = list(_S21_HV_MODEL_COMMANDS[board_target])
                if board_target == "am2-s19pro-plus-hydro":
                    from dcent_toolbox.core import s19_pro_plus_hydro_model_media as model
                    identity = {"publisher_hashboard_ids": list(model.PUBLISHER_HASHBOARDS),
                                "original_psu_from_publisher": model.PUBLISHER_ORIGINAL_PSU,
                                "model_commands": list(S19_PRO_PLUS_HYDRO_MODEL_COMMANDS)}
                if roster := _hydro_stock_hashboard_selectors(board_target):
                    identity["stock_hashboard_selectors"] = list(roster)
                return {
                    "board_target": board_target, "source_artifacts": sources,
                    "plan_command": row.sdcard_commands[0], "proof_ceiling": row.proof_ceiling,
                    **commands, **identity,
                }
    return None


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
