# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canonical census of boot and controller-programmer interfaces.

This module is deliberately a data registry, not a dispatcher.  It imports no
implementation module, stores no callable, opens no path, and performs no
device, network, boot, install, recovery, or writer operation.  The
``existing_execution`` field records the maximum behaviour of source that
already exists; it is an observation and never authority granted by this
registry.

The census covers locally held FSBL, U-Boot, BootROM, PIC/dsPIC programmer,
and recovery-loader evidence.  A surface which cannot be assigned a truthful
typed state is retained in :data:`UNRESOLVED_BOOT_PROGRAMMER_SURFACES` rather
than promoted into an interface row.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Final, Optional, Tuple, Union


class InterfaceDomain(str, Enum):
    """Primary interface family, not an execution dispatch key."""

    FSBL = "fsbl"
    UBOOT = "u_boot"
    BOOTROM = "bootrom"
    PIC_PROGRAMMER = "pic_programmer"
    DSPIC_PROGRAMMER = "dspic_programmer"
    RECOVERY_LOADER = "recovery_loader"


class ImplementationState(str, Enum):
    """Current source/evidence state, independent of registry authority."""

    IMMUTABLE_HOST_VERIFIER = "immutable_host_verifier"
    HOST_ARTIFACT_PRODUCER = "host_artifact_producer"
    READ_ONLY_DEVICE_INSPECTOR = "read_only_device_inspector"
    RESEARCH_ONLY = "research_only"
    RESEARCH_COMPILE_GATED_EXECUTABLE = "research_compile_gated_executable"
    FAIL_CLOSED_UNIMPLEMENTED = "fail_closed_unimplemented"
    OPERATOR_GATED_EXECUTABLE = "operator_gated_executable"
    SHIPPED_DIRECT_EXECUTABLE = "shipped_direct_executable"
    LEGACY_LOCAL_EXECUTABLE = "legacy_local_executable"
    HELD_ARTIFACT_ONLY = "held_artifact_only"
    PHYSICAL_ONLY = "physical_only"


class ContactSurface(str, Enum):
    """Maximum contact made by the already-existing source."""

    NONE = "none"
    HOST_REGULAR_FILE = "host_regular_file"
    HOST_BLOCK_DEVICE = "host_block_device"
    TARGET_SERIAL = "target_serial"
    TARGET_USB = "target_usb"
    TARGET_I2C = "target_i2c"
    MANUAL_PHYSICAL = "manual_physical"


class OperatorGate(str, Enum):
    """Gate on existing source; never a gate supplied by this registry."""

    NOT_APPLICABLE = "not_applicable"
    NONE = "none"
    EXPLICIT_CONFIRMATION = "explicit_confirmation"
    COMPILE_FEATURE_AND_CONFIRMATION = "compile_feature_and_confirmation"
    MANUAL_PHYSICAL = "manual_physical"


class InterfaceId(str, Enum):
    """Exhaustive IDs for normalized interface rows."""

    ZYNQ_BOOTGEN_FSBL_EVIDENCE = "zynq_bootgen_fsbl_evidence"
    AM335X_SPL_BOOTBIN_EVIDENCE = "am335x_spl_bootbin_evidence"
    UBOOT_LEGACY_IMAGE_VERIFIER = "uboot_legacy_image_verifier"
    UBOOT_FIT_IMAGE_VERIFIER = "uboot_fit_image_verifier"
    UBOOT_ENVIRONMENT_CODEC = "uboot_environment_codec"
    UBOOT_UART_CONSOLE = "uboot_uart_console"
    UBOOT_UART_LEGACY_CATCH = "uboot_uart_legacy_catch"
    ZYNQ_SD_IMAGE_BUILDER = "zynq_sd_image_builder"
    ZYNQ_SD_RAW_MEDIA_WRITER = "zynq_sd_raw_media_writer"
    AMLOGIC_SIGNED_RECOVERY_EVIDENCE = "amlogic_signed_recovery_evidence"
    AMLOGIC_WORLD_MODE_BURN = "amlogic_world_mode_burn"
    CV1835_FIP_RECOVERY_EVIDENCE = "cv1835_fip_recovery_evidence"
    K230_KBURN_READ_ONLY = "k230_kburn_read_only"
    ALLWINNER_H616_BOOT_CHAIN_RESEARCH = "allwinner_h616_boot_chain_research"
    WHATSMINER_ASICDIP_RECOVERY_EVIDENCE = "whatsminer_asicdip_recovery_evidence"
    ESP_ROM_SERIAL_FLASH = "esp_rom_serial_flash"
    S9_PIC16_READ_ONLY_INSPECTOR = "s9_pic16_read_only_inspector"
    PIC_RECOVERY_NO_ACTION_PLAN = "pic_recovery_no_action_plan"
    PIC_HEX_HELD_INPUTS = "pic_hex_held_inputs"
    PIC16_LEGACY_I2C_WRITERS = "pic16_legacy_i2c_writers"
    PIC1704_REGISTER_PROGRAMMER_RESEARCH = "pic1704_register_programmer_research"
    PIC1704_FRAMED_PROGRAMMER_RESEARCH = "pic1704_framed_programmer_research"
    PIC1704_STOCK_PROGRAMMER_RESEARCH = "pic1704_stock_programmer_research"
    PIC1704_PROTOCOL_ROUTER_RESEARCH = "pic1704_protocol_router_research"
    DSPIC_FW86_PROGRAMMER_RESEARCH = "dspic_fw86_programmer_research"
    DSPIC_STANDALONE_RECOVERY_REFUSAL = "dspic_standalone_recovery_refusal"
    MICROCHIP_ICSP_PHYSICAL_RECOVERY = "microchip_icsp_physical_recovery"


class UnresolvedSurfaceId(str, Enum):
    """Exact identities for surfaces intentionally left unnormalized."""

    ZYNQ_BOOTGEN_GENERIC_DECOMPOSITION = "zynq_bootgen_generic_decomposition"
    CV1835_BOOTROM_TRANSPORT = "cv1835_bootrom_transport"
    K230_MUTATION_PHASES = "k230_mutation_phases"
    ALLWINNER_H616_BROM_LOADER = "allwinner_h616_brom_loader"
    PIC_LEGACY_SCRIPT_FAMILY = "pic_legacy_script_family"
    PIC_ICSP_BOARD_PROFILES = "pic_icsp_board_profiles"
    UBOOT_TARGET_COVERAGE = "uboot_target_coverage"


@dataclass(frozen=True)
class HeldArtifact:
    """One exact regular-file identity used only as local evidence."""

    path: str
    size_bytes: int
    sha256: str
    role: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "role": self.role,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class ExistingExecution:
    """Observed maximum behaviour of source that predates this registry."""

    contact_surface: ContactSurface
    produces_host_artifact: bool
    can_write_persistent_media: bool
    can_initiate_code_execution: bool
    operator_gate: OperatorGate
    shipped_surface: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "can_initiate_code_execution": self.can_initiate_code_execution,
            "can_write_persistent_media": self.can_write_persistent_media,
            "contact_surface": self.contact_surface.value,
            "operator_gate": self.operator_gate.value,
            "produces_host_artifact": self.produces_host_artifact,
            "shipped_surface": self.shipped_surface,
        }


@dataclass(frozen=True)
class RegistryAuthority:
    """Authority supplied by this registry.  Every field is permanently false."""

    boot: bool = False
    device_contact: bool = False
    execution: bool = False
    install: bool = False
    materialization: bool = False
    payload_substitution: bool = False
    recovery: bool = False
    write: bool = False

    def to_dict(self) -> Dict[str, bool]:
        return {
            "boot": self.boot,
            "device_contact": self.device_contact,
            "execution": self.execution,
            "install": self.install,
            "materialization": self.materialization,
            "payload_substitution": self.payload_substitution,
            "recovery": self.recovery,
            "write": self.write,
        }


_NO_AUTHORITY: Final = RegistryAuthority()


@dataclass(frozen=True)
class BootProgrammerInterface:
    """One normalized source/evidence family without callable authority."""

    interface_id: InterfaceId
    domain: InterfaceDomain
    platform: str
    transport_or_format: str
    implementation_state: ImplementationState
    existing_execution: ExistingExecution
    source_refs: Tuple[str, ...]
    held_artifacts: Tuple[HeldArtifact, ...]
    proven_facts: Tuple[str, ...]
    proof_limits: Tuple[str, ...]
    registry_authority: RegistryAuthority = _NO_AUTHORITY

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain.value,
            "existing_execution": self.existing_execution.to_dict(),
            "held_artifacts": [artifact.to_dict() for artifact in self.held_artifacts],
            "implementation_state": self.implementation_state.value,
            "interface_id": self.interface_id.value,
            "platform": self.platform,
            "proof_limits": list(self.proof_limits),
            "proven_facts": list(self.proven_facts),
            "registry_authority": self.registry_authority.to_dict(),
            "source_refs": list(self.source_refs),
            "transport_or_format": self.transport_or_format,
        }


@dataclass(frozen=True)
class UnresolvedBootProgrammerSurface:
    """A real surface for which a normalized executable contract is unproven."""

    surface_id: UnresolvedSurfaceId
    domain: InterfaceDomain
    state: str
    source_refs: Tuple[str, ...]
    exact_blocker: str
    next_evidence: str
    authority_granted: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "authority_granted": self.authority_granted,
            "domain": self.domain.value,
            "exact_blocker": self.exact_blocker,
            "next_evidence": self.next_evidence,
            "source_refs": list(self.source_refs),
            "state": self.state,
            "surface_id": self.surface_id.value,
        }


def _execution(
    contact_surface: ContactSurface = ContactSurface.NONE,
    *,
    produces_host_artifact: bool = False,
    can_write_persistent_media: bool = False,
    can_initiate_code_execution: bool = False,
    operator_gate: OperatorGate = OperatorGate.NOT_APPLICABLE,
    shipped_surface: bool = True,
) -> ExistingExecution:
    return ExistingExecution(
        contact_surface=contact_surface,
        produces_host_artifact=produces_host_artifact,
        can_write_persistent_media=can_write_persistent_media,
        can_initiate_code_execution=can_initiate_code_execution,
        operator_gate=operator_gate,
        shipped_surface=shipped_surface,
    )


def _artifact(path: str, size_bytes: int, sha256: str, role: str) -> HeldArtifact:
    return HeldArtifact(path=path, size_bytes=size_bytes, sha256=sha256, role=role)


_S9_ZYNQ_BOOT = _artifact(
    "research/extractions/antminer-stock/s9/"
    "autofreq-201907311618-user-Update2UBI-sig/fw_extracted/xilinx/BOOT.bin",
    2_559_872,
    "112dce2e35662fb7423f711b216f3ed23d603a5de6bb633d755517c5e072bf38",
    "held Zynq BOOT.bin anchor; not a generic FSBL identity",
)
_S17_ZYNQ_BOOT = _artifact(
    "research/extractions/antminer-stock/s17/unknown-sd/"
    "sd_set_default_password_enhanced_0527_S17/"
    "sd_set_default_password_enhanced_0527_S17/bin/BOOT.bin",
    2_751_032,
    "1bb18abbecbd45c33f81a9d5d3175b7f723d3fa87fb5d18a79462680e8c486bf",
    "held S17 Zynq recovery BOOT.bin anchor",
)
_S19PRO_AMLOGIC_UBOOT = _artifact(
    "research/extractions/antminer-stock/s19pro/stock-20211119/aml_sdc_burn.UBOOT.ENC",
    818_688,
    "a4ab10225672ea05625995a4f1089a5a332d7162eaeec0c3507b2d3eecd5a216",
    "held encrypted Amlogic recovery bootloader",
)
_S19PRO_CV1835_FIP = _artifact(
    "research/extractions/antminer-stock/s19pro/stock-20230311/fip.bin",
    493_568,
    "cc2894e19c8b0d5756bd0e2d8714b8dd9d56855a9e38c4e19ffb340b47a0c53b",
    "held CV1835 FIP whose destination remains unproven",
)
_WHATS_MINER_H616_UPDATE = _artifact(
    "research/extractions/whatsminer/stock/m2x-2022/h616.bin",
    6_407_884,
    "e0b6844bed61eb9587fcbf3f80e1147f75c637633c96870bef418ceb7e7691dc",
    "held H616 update payload; not a BootROM loader",
)
_WHATSMINER_ASICDIP_IMAGE = _artifact(
    "research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/"
    "Whatsminer-ALL-Models_1.6.0.1_h616-after20231213.img",
    82_381_840,
    "f6a0f3f95c90aa20b091172f424a7ba43bf6e0e023b904689e95630b2b18c170",
    "held IMAGEWTY recovery image; distribution labels are not hardware identity",
)

_PIC_HEX_ARTIFACTS: Final = (
    _artifact(
        "research/extractions/pic-firmware/s17/S17+PIC.hex",
        20_752,
        "ea101608283f6b9175fa5e6fdf205859957a92fa4c4a623979ab2cfee85f885d",
        "held Intel HEX input; programmer applicability unproven",
    ),
    _artifact(
        "research/extractions/pic-firmware/s17/S17ePIC.hex",
        55_286,
        "bde15c70845d6e82d1e54926ea04076f87b91282b82ca5e06172cc3c1a1af713",
        "held Intel HEX input; duplicate bytes do not prove board identity",
    ),
    _artifact(
        "research/extractions/pic-firmware/s17/S17PIC.hex",
        55_286,
        "bde15c70845d6e82d1e54926ea04076f87b91282b82ca5e06172cc3c1a1af713",
        "held Intel HEX input; duplicate bytes do not prove board identity",
    ),
    _artifact(
        "research/extractions/pic-firmware/s9/3.4.hex",
        23_137,
        "b02beef587fec1b76b48b7bdbd7ba1d39cf6924341af221d73373f78e248c460",
        "held S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/extractions/pic-firmware/s9/4.21.hex",
        23_137,
        "20cdb3b3c9679be39beb61d3b9f9b417f0f2ceca79c991351213102afe8d6ef4",
        "held S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/extractions/pic-firmware/s9/PIC16F1704_s9_v2_42.hex",
        23_137,
        "2bc2c45f60b0bac7e4d0d0960f076a7aa3aebd75ae16ec660f50ac79d8f3d31b",
        "held S9 PIC16F1704 Intel HEX input",
    ),
    _artifact(
        "research/extractions/pic-firmware/s9/v1.9.hex",
        23_137,
        "38bb49b3bc35be95cda2dbf4c7ef5a6fcc0bf0b93fdc50aa7ec10dee742d3717",
        "held S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/extractions/pic-firmware/s9/v3.9.hex",
        23_137,
        "c4d6a15cb654d473507f2947ddf17a95d932de475fed92206122a794c6bac84b",
        "held S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/extractions/pic-firmware/s9/V4.31.hex",
        46_177,
        "eb80f6cf641c5f2669515277731aef8d3fca7a0522d93c63b42ca01df9d54a3b",
        "held S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/extractions/pic-firmware/s9/V5.1.hex",
        23_137,
        "575d2bd06fa8f4203a45024c5a959adfc18709d2787717b3d68267bf0c46a9e1",
        "held S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/extractions/s9-pic-firmware/v1.9/source.hex",
        23_137,
        "38bb49b3bc35be95cda2dbf4c7ef5a6fcc0bf0b93fdc50aa7ec10dee742d3717",
        "duplicate held S9 PIC Intel HEX source",
    ),
    _artifact(
        "research/extractions/s9-pic-firmware/v3.4/source.hex",
        23_137,
        "b02beef587fec1b76b48b7bdbd7ba1d39cf6924341af221d73373f78e248c460",
        "duplicate held S9 PIC Intel HEX source",
    ),
    _artifact(
        "research/extractions/s9-pic-firmware/v3.9/source.hex",
        23_137,
        "c4d6a15cb654d473507f2947ddf17a95d932de475fed92206122a794c6bac84b",
        "duplicate held S9 PIC Intel HEX source",
    ),
    _artifact(
        "research/extractions/s9-pic-firmware/v4.21/source.hex",
        23_137,
        "20cdb3b3c9679be39beb61d3b9f9b417f0f2ceca79c991351213102afe8d6ef4",
        "duplicate held S9 PIC Intel HEX source",
    ),
    _artifact(
        "research/extractions/s9-pic-firmware/v4.31/source.hex",
        46_177,
        "eb80f6cf641c5f2669515277731aef8d3fca7a0522d93c63b42ca01df9d54a3b",
        "duplicate held S9 PIC Intel HEX source",
    ),
    _artifact(
        "research/extractions/s9-pic-firmware/v5.1/source.hex",
        23_137,
        "575d2bd06fa8f4203a45024c5a959adfc18709d2787717b3d68267bf0c46a9e1",
        "duplicate held S9 PIC Intel HEX source",
    ),
    _artifact(
        "research/firmware-archive/S9 PIC文件/3.4.hex",
        23_137,
        "b02beef587fec1b76b48b7bdbd7ba1d39cf6924341af221d73373f78e248c460",
        "duplicate archived S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/firmware-archive/S9 PIC文件/4.21.hex",
        23_137,
        "20cdb3b3c9679be39beb61d3b9f9b417f0f2ceca79c991351213102afe8d6ef4",
        "duplicate archived S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/firmware-archive/S9 PIC文件/v1.9.hex",
        23_137,
        "38bb49b3bc35be95cda2dbf4c7ef5a6fcc0bf0b93fdc50aa7ec10dee742d3717",
        "duplicate archived S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/firmware-archive/S9 PIC文件/v3.9.hex",
        23_137,
        "c4d6a15cb654d473507f2947ddf17a95d932de475fed92206122a794c6bac84b",
        "duplicate archived S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/firmware-archive/S9 PIC文件/V4.31.hex",
        46_177,
        "eb80f6cf641c5f2669515277731aef8d3fca7a0522d93c63b42ca01df9d54a3b",
        "duplicate archived S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/firmware-archive/S9 PIC文件/V5.1.hex",
        23_137,
        "575d2bd06fa8f4203a45024c5a959adfc18709d2787717b3d68267bf0c46a9e1",
        "duplicate archived S9 PIC Intel HEX input",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/APW121215a-Bad.hex",
        23_137,
        "0a1cbe53a3848920ccfe2f512d103b3fa7b6b55be9471166c7f031ff2e2fa8bd",
        "held APW PIC Intel HEX input; Bad label is provenance only",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/APW121215a-Good.hex",
        23_137,
        "a418c8e8fc0ca89a496cc2350efc76adcd45c7a8aa8f0dfe26e749f4917af181",
        "held APW PIC Intel HEX input; Good label is provenance only",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/APW121215b-Bad.hex",
        23_137,
        "77c2133e0f78367df6215504aaff8350911c32db01f2f83d413ee83c0d5e8194",
        "held APW PIC Intel HEX input; Bad label is provenance only",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/APW121215b-Good.hex",
        23_137,
        "ae5da7fa7d24669cc817f15b13136194990c42c6d37aef4c800b17dccfe9de8e",
        "held APW PIC Intel HEX input; Good label is provenance only",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/"
        "APW-12-EEPROMs-External-Source/PIC16F1704_APW12_1.2_V71.hex",
        23_137,
        "e7cb2c98b39ff20538878c7ed32735ce509d5592a666ae20c75beae976d59123",
        "held external-source APW PIC16F1704 Intel HEX input",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/"
        "APW-12-EEPROMs-External-Source/PIC16F1704_APW12_1215a.hex",
        23_137,
        "3ba0f83cad6a4b56fe97dd423f68b7df4a2d22bcbcfdb37ccc35caa3af9616bc",
        "held external-source APW PIC16F1704 Intel HEX input",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/"
        "APW-12-EEPROMs-External-Source/PIC16F1704_APW12_233a.hex",
        23_137,
        "f7f6b8f14156340f87b76f38a195b1dcdbf3b8f55ff8ac8ee90002b488f1e3b5",
        "held external-source APW PIC16F1704 Intel HEX input",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/"
        "APW-12-EEPROMs-External-Source/PIC16F1704_APW12_V1.3_Version_C.hex",
        23_137,
        "b85f66fd8377e03e7bed045d6d7bb774bde6dfb6a8f8816f08daf50f0d899670",
        "held external-source APW PIC16F1704 Intel HEX input",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/"
        "APW-12-EEPROMs-External-Source/PIC16F1704_APW12_Version_F.hex",
        23_137,
        "9196ec1848243dd1e0372d9c025efb8cc35573cb85ac367348e0ce6abbf6eb16",
        "held external-source APW PIC16F1704 Intel HEX input",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/"
        "APW-12-EEPROMs-External-Source/PIC16F1704_APW12_version_unknown.hex",
        23_137,
        "09f8ba2614bd2695ace0606042b7c54b758f20043bb7fed4244f88451f270323",
        "held external-source APW PIC16F1704 Intel HEX input; version unknown",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/"
        "APW-12-EEPROMs-External-Source/PIC16F1704_APW121215_Version_B.hex",
        23_137,
        "898aec0f8c3398c85eee1fbeff23a5b39fb11cbe9c0e74189f13a2e8bcd2b5b9",
        "held external-source APW PIC16F1704 Intel HEX input",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/"
        "APW-12-EEPROMs-External-Source/PIC16F1704-APW12_121215-v74_Version_C.hex",
        23_137,
        "eade30b442525e41a1b95eca2c64c59cc061f09e11a6facccdeb02234d32e149",
        "held external-source APW PIC16F1704 Intel HEX input",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/"
        "APW-12-EEPROMs-External-Source/PIC16F1704-APW12+_121417-v74_Version_A.hex",
        23_137,
        "c867e7513237f3cdd9bc34773d9a40e8d5002fa0609756693cf87f785415a5cc",
        "held external-source APW PIC16F1704 Intel HEX input",
    ),
    _artifact(
        "research/repos/HashSource/Antminer-APW12-Firmware/APW12-Generic-V1.2.hex",
        23_137,
        "77c2133e0f78367df6215504aaff8350911c32db01f2f83d413ee83c0d5e8194",
        "held APW generic-labeled PIC Intel HEX input; label is not applicability",
    ),
    _artifact(
        "research/repos/HashSource/bmminer_NBP1901_analysis/S19pro-PIC.hex",
        18_842,
        "aff1b543d0721401163f775cd972e56f0cc65904137644305b0870855f1815d8",
        "held research-repository S19 Pro-labeled PIC Intel HEX input",
    ),
)


BOOT_PROGRAMMER_INTERFACES: Final[Tuple[BootProgrammerInterface, ...]] = (
    BootProgrammerInterface(
        InterfaceId.ZYNQ_BOOTGEN_FSBL_EVIDENCE,
        InterfaceDomain.FSBL,
        "Xilinx Zynq-7000 Antminer control boards",
        "Bootgen BOOT.bin container / SD BootROM first stage",
        ImplementationState.IMMUTABLE_HOST_VERIFIER,
        _execution(ContactSurface.HOST_REGULAR_FILE),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/core/am1_sibling_sd_evidence.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/am2_xilinx_payload_codec.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/am2_xilinx_recovery.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/am2_x17_inner_media.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/am2_xilinx_held_media_census.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/s21e_xp_hydro_boot_rootfs_evidence.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/zynq_boot_image.py",
        ),
        (_S9_ZYNQ_BOOT, _S17_ZYNQ_BOOT),
        (
            "Exact held profiles bind selected BOOT.bin bytes and embedded boot strings.",
            "The S21e analyzer validates its exact Zynq container header from immutable bytes.",
            "The generic held-proven unencrypted verifier checks boot/IHT/image/PHT links, "
            "header checksums, partition extents, and immutable payload hashes.",
            "RSA certificate extents are reported as present but never cryptographically "
            "verified without an admitted key.",
        ),
        (
            "No payload materializer, encrypted/checksummed-dialect support, semantic "
            "FSBL/bitstream/U-Boot identity proof, or signer trust is supplied.",
            "A model label or common Zynq container never authorizes cross-board boot.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.AM335X_SPL_BOOTBIN_EVIDENCE,
        InterfaceDomain.FSBL,
        "TI AM335x BeagleBone Antminer control boards",
        "VNish boot.bin / SPL and stock sd2nand evidence",
        ImplementationState.IMMUTABLE_HOST_VERIFIER,
        _execution(ContactSurface.HOST_REGULAR_FILE),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/core/am3_bb_install_evidence.py",
            "tools/vnish_bb_boot_bin/vnish_bootbin_decrypt.py",
            "tools/vnish_bb_boot_bin/decode_header.py",
        ),
        (),
        (
            "Exact profiles pin four model-scoped VNish boot.bin identities.",
            "The offline research decoder does not contact an AM335x board.",
        ),
        (
            "The decoder is research tooling, not a general AM335x ROM loader.",
            "Held archive evidence does not prove physical SD boot or persistent install.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.UBOOT_LEGACY_IMAGE_VERIFIER,
        InterfaceDomain.UBOOT,
        "U-Boot legacy-image users",
        "64-byte legacy header and payload CRC32",
        ImplementationState.IMMUTABLE_HOST_VERIFIER,
        _execution(),
        ("projects/dcent-toolbox/src/dcent_toolbox/core/uboot_legacy_image.py",),
        (),
        ("Verifies magic, declared extent, header CRC, payload CRC, and bounded identifiers.",),
        ("Structural CRC integrity is not signer trust, target identity, or boot authority.",),
    ),
    BootProgrammerInterface(
        InterfaceId.UBOOT_FIT_IMAGE_VERIFIER,
        InterfaceDomain.UBOOT,
        "U-Boot FIT users",
        "flattened-image-tree metadata, references, and image hashes",
        ImplementationState.IMMUTABLE_HOST_VERIFIER,
        _execution(),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/core/fit_image.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/flattened_device_tree.py",
        ),
        (),
        ("Uses the bounded FDT parser and verifies FIT image/config/hash coherence.",),
        ("A present RSA signature is reported but not trusted without an admitted key.",),
    ),
    BootProgrammerInterface(
        InterfaceId.UBOOT_ENVIRONMENT_CODEC,
        InterfaceDomain.UBOOT,
        "Zynq U-Boot environment users",
        "standard/redundant environment CRC32 codec",
        ImplementationState.HOST_ARTIFACT_PRODUCER,
        _execution(produces_host_artifact=True),
        ("projects/dcent-toolbox/src/dcent_toolbox/core/uboot_env.py",),
        (),
        ("Parses environments and can return newly built environment bytes.",),
        (
            "The codec has no device writer but its output is mutation-capable payload data.",
            "This registry supplies no materialization or flash authority for those bytes.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.UBOOT_UART_CONSOLE,
        InterfaceDomain.UBOOT,
        "AM335x BB18 and documented serial-console rescue targets",
        "115200/9600 8N1 UART and U-Boot command shell",
        ImplementationState.OPERATOR_GATED_EXECUTABLE,
        _execution(
            ContactSurface.TARGET_SERIAL,
            can_write_persistent_media=True,
            can_initiate_code_execution=True,
            operator_gate=OperatorGate.EXPLICIT_CONFIRMATION,
        ),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/locked_install/uboot_console.py",
            "projects/dcent-toolbox/src/dcent_toolbox/unlocks/uboot_console.py",
        ),
        (),
        (
            "The packaged driver opens serial only after explicit live confirmation.",
            "It can issue RAM boot/root-shell commands and separately confirmed saveenv.",
        ),
        ("Registry presence does not satisfy either execution confirmation gate.",),
    ),
    BootProgrammerInterface(
        InterfaceId.UBOOT_UART_LEGACY_CATCH,
        InterfaceDomain.UBOOT,
        "Zynq U-Boot laboratory targets",
        "ungated SysRq/U-Boot serial catch and root-shell script",
        ImplementationState.LEGACY_LOCAL_EXECUTABLE,
        _execution(
            ContactSurface.TARGET_SERIAL,
            can_write_persistent_media=True,
            can_initiate_code_execution=True,
            operator_gate=OperatorGate.NONE,
            shipped_surface=False,
        ),
        ("tools/uboot_catch.py",),
        (),
        (
            "The loose script opens serial at module execution, reboots the target, "
            "boots init=/bin/sh, remounts root read-write, and changes the root password.",
        ),
        (
            "It has no confirmation gate and is not packaged or target-admitted authority.",
            "A legacy catch script is not proof of support for an arbitrary U-Boot target.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.ZYNQ_SD_IMAGE_BUILDER,
        InterfaceDomain.RECOVERY_LOADER,
        "Xilinx Zynq SD BootROM recovery",
        "regular-file FAT32 recovery image builder",
        ImplementationState.HOST_ARTIFACT_PRODUCER,
        _execution(
            ContactSurface.HOST_REGULAR_FILE,
            produces_host_artifact=True,
        ),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/unlocks/sd_card_builder.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/recovery_media.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/am1_legacy_external_media.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/am1_sibling_external_media.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/am2_xilinx_dcent_media.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/am2_xilinx_recovery.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/am2_x17_inner_media.py",
        ),
        (_S9_ZYNQ_BOOT,),
        ("The builder emits and verifies a regular image; it refuses raw device paths.",),
        ("Host image creation is separate from raw-media write, BootROM selection, and boot.",),
    ),
    BootProgrammerInterface(
        InterfaceId.ZYNQ_SD_RAW_MEDIA_WRITER,
        InterfaceDomain.RECOVERY_LOADER,
        "removable SD media for staged boot/recovery",
        "cross-platform raw host block-device writer",
        ImplementationState.SHIPPED_DIRECT_EXECUTABLE,
        _execution(
            ContactSurface.HOST_BLOCK_DEVICE,
            can_write_persistent_media=True,
            operator_gate=OperatorGate.NONE,
        ),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/core/sdcard_writer.py",
            "projects/dcent-toolbox/src/dcent_toolbox/cli/commands/sdcard.py",
        ),
        (),
        (
            "The public writer can write a verified image directly to selected SD media; "
            "the CLI wrapper adds a separate operator gate.",
        ),
        (
            "Raw-media success is not physical selector, target identity, BootROM load, or boot proof.",
            "The registry cannot call or confirm the writer.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.AMLOGIC_SIGNED_RECOVERY_EVIDENCE,
        InterfaceDomain.RECOVERY_LOADER,
        "Bitmain Amlogic A113D controller families",
        "signed BMU handler and encrypted vendor recovery bundle evidence",
        ImplementationState.IMMUTABLE_HOST_VERIFIER,
        _execution(ContactSurface.HOST_REGULAR_FILE),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/core/amlogic_signed_handler_evidence.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/amlogic_vendor_sd_bundle.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/amlogic_package_evidence.py",
        ),
        (_S19PRO_AMLOGIC_UBOOT,),
        (
            "Exact profiles separate package integrity, handler dispatch, and root provenance.",
            "Held encrypted U-Boot bytes are pinned without claiming decryption or execution.",
        ),
        (
            "A recovery-bundle label is not physical PCB identity or handler acceptance.",
            "Incomplete Git LFS pointers remain incomplete evidence.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.AMLOGIC_WORLD_MODE_BURN,
        InterfaceDomain.BOOTROM,
        "Bitmain Amlogic A113D world-mode targets",
        "pyamlboot or aml_burn_tool USB update protocol",
        ImplementationState.OPERATOR_GATED_EXECUTABLE,
        _execution(
            ContactSurface.TARGET_USB,
            can_write_persistent_media=True,
            operator_gate=OperatorGate.EXPLICIT_CONFIRMATION,
        ),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/locked_install/amlogic_otg_unlock.py",
            "projects/dcent-toolbox/src/dcent_toolbox/unlocks/amlogic_unlock.py",
            "projects/dcent-toolbox/src/dcent_toolbox/cli/commands/amlogic_unlock.py",
        ),
        (_S19PRO_AMLOGIC_UBOOT,),
        ("Existing source can probe mode and drive an external burn subprocess after gates.",),
        (
            "Burn-process success is not target boot, unlock, or miner acceptance proof.",
            "The registry imports neither driver nor subprocess surface.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.CV1835_FIP_RECOVERY_EVIDENCE,
        InterfaceDomain.RECOVERY_LOADER,
        "Bitmain CV1835 / BCB100 controller families",
        "FIP and CIMG recovery-component evidence",
        ImplementationState.HELD_ARTIFACT_ONLY,
        _execution(ContactSurface.HOST_REGULAR_FILE),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/core/cv1835_bcb100_variant_evidence.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/cv1835_bcb100_recovery_plan.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/bcb100_external_media_evidence.py",
        ),
        (_S19PRO_CV1835_FIP,),
        ("Exact held profiles pin FIP and recovery members and validate bounded CIMG metadata.",),
        (
            "No held cvi_burn source/protocol binds FIP to a safe host transport.",
            "The FIP destination and eMMC boot-partition target remain unproven.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.K230_KBURN_READ_ONLY,
        InterfaceDomain.BOOTROM,
        "Canaan K230 (Avalon Nano 3s / Avalon Q research)",
        "KBURN 60-byte USB frames at VID:PID 29f1:0230",
        ImplementationState.READ_ONLY_DEVICE_INSPECTOR,
        _execution(ContactSurface.TARGET_USB),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/transport/k230_kburn.py",
            "research/avalon/K230_SOC_REFERENCE.md",
            "research/avalon/AVALON_MM_K230_INDUSTRIAL_RE.md",
        ),
        (),
        (
            "The shipped transport can enumerate, detect BROM/U-Boot mode, probe, and read info.",
            "Erase, write, loader upload, re-enumeration, and reboot methods fail closed.",
        ),
        (
            "Read-only USB contact is not a writer or recovery-loader implementation.",
            "No exact held K230 loader payload is present in the local corpus.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.ALLWINNER_H616_BOOT_CHAIN_RESEARCH,
        InterfaceDomain.BOOTROM,
        "WhatsMiner Allwinner H616 controllers",
        "BROM -> eGON Boot0 -> TOC0/TOC1 -> ATF/OP-TEE/U-Boot -> FIT",
        ImplementationState.RESEARCH_ONLY,
        _execution(shipped_surface=False),
        (
            "research/whatsminer/STOCK_2025_H616_RE.md",
            "projects/dcentos-whatsminer/docs/BOOT_CHAIN_RE.md",
            "projects/dcentos-whatsminer/docs/CB6_RESCUE_METHODOLOGY.md",
            "projects/dcentos-whatsminer/tools/scan_cb6_uboot.py",
        ),
        (_WHATS_MINER_H616_UPDATE,),
        ("Held binaries and research establish a boot-chain shape and encrypted FIT use.",),
        (
            "No local host BROM/FEL loader or exact recovery-entry protocol was found.",
            "The held h616.bin update is not admitted as a BootROM loader.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.WHATSMINER_ASICDIP_RECOVERY_EVIDENCE,
        InterfaceDomain.RECOVERY_LOADER,
        "ASICDip-labelled WhatsMiner M2x/M3x/M5x/M6x H616 distribution",
        "IMAGEWTY table, boot-component geometry, additive verifier words, and hashes",
        ImplementationState.IMMUTABLE_HOST_VERIFIER,
        _execution(ContactSurface.HOST_REGULAR_FILE),
        ("projects/dcent-toolbox/src/dcent_toolbox/core/whatsminer_asicdip_recovery.py",),
        (_WHATSMINER_ASICDIP_IMAGE,),
        (
            "The exact 36-entry IMAGEWTY table and component identities are host-verified.",
            "The image includes Boot0, boot packages, FITs, LUKS1 rootfs, and data regions.",
        ),
        (
            "IMAGEWTY additive words are integrity fields, not signatures.",
            "The outer RAR extraction lineage and physical target identity remain unverified.",
            "No extraction, recovery execution, media write, slot selection, or boot follows.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.ESP_ROM_SERIAL_FLASH,
        InterfaceDomain.BOOTROM,
        "ESP32-family DCENT_axe targets",
        "Espressif ROM serial loader via espflash/esptool",
        ImplementationState.SHIPPED_DIRECT_EXECUTABLE,
        _execution(
            ContactSurface.TARGET_SERIAL,
            can_write_persistent_media=True,
            can_initiate_code_execution=True,
            operator_gate=OperatorGate.NONE,
        ),
        (
            "projects/dcent-toolbox/src/dcent_toolbox/transport/esptool_flash.py",
            "projects/dcent-toolbox/src/dcent_toolbox/cli/commands/flash.py",
            "projects/dcent-toolbox/src/dcent_toolbox/cli/commands/build_flash.py",
        ),
        (),
        (
            "The public transport directly invokes esptool/espflash over serial; the CLI "
            "wrapper separately gates it and may reset/run the target after a successful write.",
        ),
        (
            "A completed serial write is not app-valid, boot, rollback, or mining proof.",
            "This registry exposes no transport or firmware-payload selector.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.S9_PIC16_READ_ONLY_INSPECTOR,
        InterfaceDomain.PIC_PROGRAMMER,
        "Antminer S9 PIC16F1704 at 0x55/0x56/0x57",
        "one-byte Linux I2C inspection with exact am1-s9 admission",
        ImplementationState.READ_ONLY_DEVICE_INSPECTOR,
        _execution(ContactSurface.TARGET_I2C),
        (
            "projects/dcentos/dcentrald/pic-recovery/src/main.rs",
            "projects/dcentos/dcentrald/pic-recovery/Cargo.toml",
            "projects/dcentos/docs/architecture/CONTROLLER_RECOVERY_AUTHORITY.md",
        ),
        (),
        ("The shipped binary uses I2C_SLAVE, emits no I2C write, and disables mutations.",),
        (
            "A global PIC classification does not prove a per-endpoint raw firmware byte.",
            "Inspection state grants no programmer or recovery authority.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.PIC_RECOVERY_NO_ACTION_PLAN,
        InterfaceDomain.PIC_PROGRAMMER,
        "Bitmain BeagleBone PIC recovery placeholder",
        "host-only no-command recovery plan",
        ImplementationState.FAIL_CLOSED_UNIMPLEMENTED,
        _execution(),
        ("projects/dcent-toolbox/src/dcent_toolbox/bitmain_bb/bitmain_bb_pic_recover.py",),
        (),
        ("The current plan emits notes and no bus commands.",),
        ("Controller identity and a safe byte-exact mutation contract are absent.",),
    ),
    BootProgrammerInterface(
        InterfaceId.PIC_HEX_HELD_INPUTS,
        InterfaceDomain.PIC_PROGRAMMER,
        "Held S9/S17-family controller-firmware inputs",
        "Intel HEX regular files",
        ImplementationState.HELD_ARTIFACT_ONLY,
        _execution(),
        (
            "research/extractions/pic-firmware/s9",
            "research/extractions/pic-firmware/s17",
            "research/extractions/s9-pic-firmware",
            "research/firmware-archive/S9 PIC文件",
            "research/repos/HashSource/Antminer-APW12-Firmware",
            "research/repos/HashSource/bmminer_NBP1901_analysis/S19pro-PIC.hex",
        ),
        _PIC_HEX_ARTIFACTS,
        (
            "All 37 locally held PIC-firmware HEX paths are size/SHA256 pinned; "
            "duplicate-by-hash paths remain explicit.",
        ),
        (
            "A HEX identity does not prove endpoint, MCU, board, voltage, or programmer protocol.",
            "No held input is selectable or writable through this registry.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.PIC16_LEGACY_I2C_WRITERS,
        InterfaceDomain.PIC_PROGRAMMER,
        "Antminer S9 PIC16F1704 laboratory scripts",
        "Linux /dev/i2c and Zynq /dev/mem FPGA-IIC programmers",
        ImplementationState.LEGACY_LOCAL_EXECUTABLE,
        _execution(
            ContactSurface.TARGET_I2C,
            can_write_persistent_media=True,
            can_initiate_code_execution=True,
            operator_gate=OperatorGate.NONE,
            shipped_surface=False,
        ),
        (
            "tools/pic_flasher.py",
            "tools/pic_flash_fpga_iic.py",
            "tools/deploy/s9/pic_reflash.py",
            "tools/deploy/s9/pic_reflash_stock.sh",
        ),
        (),
        (
            "Loose local scripts contain real erase/write/verify/jump operations.",
            "They are legacy laboratory executables, not packaged recovery authority.",
        ),
        (
            "Their on-wire claims are not promoted into a shipped canonical programmer.",
            "No confirmation in this registry can invoke or legitimize them.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.PIC1704_REGISTER_PROGRAMMER_RESEARCH,
        InterfaceDomain.PIC_PROGRAMMER,
        "PIC16F1704 research targets",
        "inferred register-style 0x01/0x05/0x09 programmer",
        ImplementationState.RESEARCH_COMPILE_GATED_EXECUTABLE,
        _execution(
            ContactSurface.TARGET_I2C,
            can_write_persistent_media=True,
            can_initiate_code_execution=True,
            operator_gate=OperatorGate.COMPILE_FEATURE_AND_CONFIRMATION,
            shipped_surface=False,
        ),
        (
            "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/mod.rs",
            "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/programmer.rs",
        ),
        (),
        ("Source is compile-feature-gated research with explicit bricked-target gates.",),
        ("No shipped consumer and no terminal sacrificial-hardware validation exists.",),
    ),
    BootProgrammerInterface(
        InterfaceId.PIC1704_FRAMED_PROGRAMMER_RESEARCH,
        InterfaceDomain.PIC_PROGRAMMER,
        "PIC16F1704 research targets",
        "inferred framed REG_CMD 0x10..0x15 programmer",
        ImplementationState.RESEARCH_ONLY,
        _execution(
            operator_gate=OperatorGate.COMPILE_FEATURE_AND_CONFIRMATION,
            shipped_surface=False,
        ),
        (
            "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/mod.rs",
            "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/programmer_v2.rs",
        ),
        (),
        ("A second, incompatible framed dialect is retained as research source.",),
        ("Placeholder vectors and inferred commands prevent a shipped protocol claim.",),
    ),
    BootProgrammerInterface(
        InterfaceId.PIC1704_STOCK_PROGRAMMER_RESEARCH,
        InterfaceDomain.PIC_PROGRAMMER,
        "stock PIC16F1704 research targets",
        "Ghidra-derived 0x55 framing, additive checksum, and two-phase write",
        ImplementationState.RESEARCH_ONLY,
        _execution(
            operator_gate=OperatorGate.COMPILE_FEATURE_AND_CONFIRMATION,
            shipped_surface=False,
        ),
        (
            "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/mod.rs",
            "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/programmer_stock.rs",
        ),
        (),
        ("Source records a stock-binary-derived dialect distinct from the other two.",),
        ("Static extraction is not a validated or shipped board programmer.",),
    ),
    BootProgrammerInterface(
        InterfaceId.PIC1704_PROTOCOL_ROUTER_RESEARCH,
        InterfaceDomain.PIC_PROGRAMMER,
        "PIC16F1704 research targets",
        "host-safe stock SEEK ACK versus framed-v2 routing decision",
        ImplementationState.RESEARCH_ONLY,
        _execution(
            operator_gate=OperatorGate.COMPILE_FEATURE_AND_CONFIRMATION,
            shipped_surface=False,
        ),
        (
            "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/mod.rs",
            "projects/dcentos/dcentrald/dcentrald-asic/src/pic1704/reflash.rs",
        ),
        (),
        ("Pure decision logic classifies a supplied stock SEEK ACK as stock or v2.",),
        (
            "No source in this row probes I2C; a future caller must supply the observation.",
            "Fallback-to-v2 policy is research and is not executable routing authority.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.DSPIC_FW86_PROGRAMMER_RESEARCH,
        InterfaceDomain.DSPIC_PROGRAMMER,
        "AM2 dsPIC fw=0x86 research targets",
        "partial register/framed bootloader recovery research",
        ImplementationState.RESEARCH_COMPILE_GATED_EXECUTABLE,
        _execution(
            ContactSurface.TARGET_I2C,
            can_initiate_code_execution=True,
            operator_gate=OperatorGate.COMPILE_FEATURE_AND_CONFIRMATION,
            shipped_surface=False,
        ),
        (
            "projects/dcentos/dcentrald/dcentrald-asic/src/dspic/mod.rs",
            "projects/dcentos/dcentrald/dcentrald-asic/src/dspic/recovery_fw86.rs",
        ),
        (),
        ("Read/version/jump research is separated from the refused destructive phase.",),
        (
            "Seek/erase/write wire bytes remain partial and no shipped consumer exists.",
            "The source itself directs deterministic recovery to physical ICSP.",
        ),
    ),
    BootProgrammerInterface(
        InterfaceId.DSPIC_STANDALONE_RECOVERY_REFUSAL,
        InterfaceDomain.DSPIC_PROGRAMMER,
        "Bitmain dsPIC voltage controllers",
        "standalone dspic-flash command boundary",
        ImplementationState.FAIL_CLOSED_UNIMPLEMENTED,
        _execution(),
        (
            "projects/dcentos/dcentrald/pic-recovery/src/dspic_flash_main.rs",
            "projects/dcentos/dcentrald/pic-recovery/Cargo.toml",
            "projects/dcentos/docs/architecture/CONTROLLER_RECOVERY_AUTHORITY.md",
        ),
        (),
        ("The shipped standalone command reports status and refuses hardware operations.",),
        ("Endpoint identity, bus ownership, and byte-exact write protocol are unproven.",),
    ),
    BootProgrammerInterface(
        InterfaceId.MICROCHIP_ICSP_PHYSICAL_RECOVERY,
        InterfaceDomain.DSPIC_PROGRAMMER,
        "PIC16F1704 and dsPIC controller devices",
        "manual ICSP with an external programmer",
        ImplementationState.PHYSICAL_ONLY,
        _execution(
            ContactSurface.MANUAL_PHYSICAL,
            operator_gate=OperatorGate.MANUAL_PHYSICAL,
            shipped_surface=False,
        ),
        (
            "projects/dcentos/docs/architecture/CONTROLLER_RECOVERY_AUTHORITY.md",
            "projects/dcentos/dcentrald/pic-recovery/src/dspic_flash_main.rs",
        ),
        (),
        ("The normative recovery boundary identifies physical ICSP as deterministic recovery.",),
        (
            "No exhaustive per-board pad, voltage, tool, or image-applicability profile is held.",
            "The registry supplies instructions for no physical operation.",
        ),
    ),
)


_LOOSE_PIC_SOURCE_REFS: Final = (
    "projects/dcent-toolbox/src/dcent_toolbox/_tools/pic_protocol_analyzer.py",
    "tools/deploy/s9/ab_test_pic.py",
    "tools/deploy/s9/careful_pic_test.py",
    "tools/deploy/s9/pic_bmminer_test.py",
    "tools/deploy/s9/pic_check_flash.py",
    "tools/deploy/s9/pic_deep_probe.py",
    "tools/deploy/s9/pic_diagnostic.sh",
    "tools/deploy/s9/pic_flash_reader.py",
    "tools/deploy/s9/pic_flash_test.sh",
    "tools/deploy/s9/pic_i2c_test.py",
    "tools/deploy/s9/pic_init.py",
    "tools/deploy/s9/pic_init_v2.py",
    "tools/deploy/s9/pic_jump_multi.py",
    "tools/deploy/s9/pic_jump_test.py",
    "tools/deploy/s9/pic_jump_test2.py",
    "tools/deploy/s9/pic_jump_test3.py",
    "tools/deploy/s9/pic_probe.py",
    "tools/deploy/s9/pic_recovery.py",
    "tools/diag_pic_uart.py",
    "tools/extract_i2c0_dspic_trace.py",
    "tools/pic_erase_test.py",
    "tools/pic_init_clean.py",
    "tools/pic_protocol_analyzer.py",
    "tools/pic_test.py",
    "tools/pic_test2.py",
    "tools/pic_test3.py",
    "tools/pic_voltage_test.py",
)


UNRESOLVED_BOOT_PROGRAMMER_SURFACES: Final[Tuple[UnresolvedBootProgrammerSurface, ...]] = (
    UnresolvedBootProgrammerSurface(
        UnresolvedSurfaceId.ZYNQ_BOOTGEN_GENERIC_DECOMPOSITION,
        InterfaceDomain.FSBL,
        "bounded-structure-covered-semantic-identity-unresolved",
        (
            "projects/dcent-toolbox/src/dcent_toolbox/core/am1_sibling_sd_evidence.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/s21e_xp_hydro_boot_rootfs_evidence.py",
            "projects/dcent-toolbox/src/dcent_toolbox/core/zynq_boot_image.py",
        ),
        "A generic immutable verifier now proves the held unencrypted Bootgen structure, "
        "boundaries, and byte identities, but intentionally exposes no payload materializer "
        "or semantic FSBL/bitstream/U-Boot and target-compatibility oracle.",
        "Admit exact payload-format profiles and target bindings independently; retain "
        "certificate trust as unverified until a separate public key is admitted.",
    ),
    UnresolvedBootProgrammerSurface(
        UnresolvedSurfaceId.CV1835_BOOTROM_TRANSPORT,
        InterfaceDomain.BOOTROM,
        "missing-held-protocol",
        ("projects/dcent-toolbox/src/dcent_toolbox/core/cv1835_bcb100_recovery_plan.py",),
        "No held cvi_burn executable/source or exact CV1835 BootROM USB contract exists; "
        "fip.bin has no proven destination.",
        "Acquire cvi_burn source or an exact passive USB trace plus destination/readback proof.",
    ),
    UnresolvedBootProgrammerSurface(
        UnresolvedSurfaceId.K230_MUTATION_PHASES,
        InterfaceDomain.RECOVERY_LOADER,
        "explicit-stubs",
        (
            "projects/dcent-toolbox/src/dcent_toolbox/transport/k230_kburn.py",
            "tools/dcent-web-flasher/src/webusb/k230-stub.ts",
        ),
        "Loader upload, re-enumeration, erase, write, and reboot deliberately raise "
        "NotImplementedError.",
        "Admit an exact loader and sacrificial-device trace before considering any mutation.",
    ),
    UnresolvedBootProgrammerSurface(
        UnresolvedSurfaceId.ALLWINNER_H616_BROM_LOADER,
        InterfaceDomain.RECOVERY_LOADER,
        "research-chain-only",
        (
            "research/whatsminer/STOCK_2025_H616_RE.md",
            "projects/dcentos-whatsminer/docs/CB6_RESCUE_METHODOLOGY.md",
        ),
        "The boot chain is researched but no exact local BROM/FEL host protocol, loader "
        "payload, or recovery-entry transaction is held.",
        "Acquire passive recovery-mode enumeration and a vendor/published loader contract.",
    ),
    UnresolvedBootProgrammerSurface(
        UnresolvedSurfaceId.PIC_LEGACY_SCRIPT_FAMILY,
        InterfaceDomain.PIC_PROGRAMMER,
        "mixed-unstructured-local-prototypes",
        _LOOSE_PIC_SOURCE_REFS,
        "Loose diagnostics mix reads, command writes, voltage changes, jumps, erases, and "
        "offline analysis; they cannot truthfully share one authority tuple.",
        "Retire or individually admit each script against the normative recovery boundary.",
    ),
    UnresolvedBootProgrammerSurface(
        UnresolvedSurfaceId.PIC_ICSP_BOARD_PROFILES,
        InterfaceDomain.DSPIC_PROGRAMMER,
        "manual-recovery-unprofiled",
        ("projects/dcentos/docs/architecture/CONTROLLER_RECOVERY_AUTHORITY.md",),
        "Physical ICSP is the deterministic fallback, but exact per-board pads, voltages, "
        "MCU IDs, tool settings, and applicable image pins are not exhaustively held.",
        "Capture first-party board/service documentation and positive-control readbacks.",
    ),
    UnresolvedBootProgrammerSurface(
        UnresolvedSurfaceId.UBOOT_TARGET_COVERAGE,
        InterfaceDomain.UBOOT,
        "target-specific-live-driver",
        (
            "projects/dcent-toolbox/src/dcent_toolbox/locked_install/uboot_console.py",
            "tools/uboot_catch.py",
        ),
        "One live serial driver and one legacy catcher do not establish prompt, baud, pinout, "
        "environment, or command safety for every held U-Boot family.",
        "Add a read-only transcript and exact pinout/baud profile per additional target.",
    ),
)


def list_boot_programmer_interfaces() -> Tuple[BootProgrammerInterface, ...]:
    """Return the immutable registry in stable ID order."""

    return tuple(sorted(BOOT_PROGRAMMER_INTERFACES, key=lambda item: item.interface_id.value))


def find_boot_programmer_interface(
    interface_id: Union[InterfaceId, str],
) -> Optional[BootProgrammerInterface]:
    """Look up registry data without importing or calling an implementation."""

    value = interface_id.value if isinstance(interface_id, InterfaceId) else interface_id
    for item in BOOT_PROGRAMMER_INTERFACES:
        if item.interface_id.value == value:
            return item
    return None


def iter_census_source_paths() -> Tuple[str, ...]:
    """Return every exact source path represented by a row or unresolved surface."""

    paths = {path for item in BOOT_PROGRAMMER_INTERFACES for path in item.source_refs}
    paths.update(path for gap in UNRESOLVED_BOOT_PROGRAMMER_SURFACES for path in gap.source_refs)
    return tuple(sorted(paths))


def boot_programmer_registry_document() -> Dict[str, Any]:
    """Return deterministic machine-readable registry data, never an action plan."""

    return {
        "interfaces": [item.to_dict() for item in list_boot_programmer_interfaces()],
        "proof_scope": {
            "boot_authority": False,
            "device_contact": "none",
            "execution_authority": False,
            "install_authority": False,
            "materialization_authority": False,
            "network_contact": "none",
            "payload_substitution_authority": False,
            "recovery_authority": False,
            "writer_authority": False,
        },
        "schema": 1,
        "unresolved_surfaces": [
            item.to_dict()
            for item in sorted(
                UNRESOLVED_BOOT_PROGRAMMER_SURFACES,
                key=lambda gap: gap.surface_id.value,
            )
        ],
    }


__all__ = [
    "BOOT_PROGRAMMER_INTERFACES",
    "BootProgrammerInterface",
    "ContactSurface",
    "ExistingExecution",
    "HeldArtifact",
    "ImplementationState",
    "InterfaceDomain",
    "InterfaceId",
    "OperatorGate",
    "RegistryAuthority",
    "UNRESOLVED_BOOT_PROGRAMMER_SURFACES",
    "UnresolvedBootProgrammerSurface",
    "UnresolvedSurfaceId",
    "boot_programmer_registry_document",
    "find_boot_programmer_interface",
    "iter_census_source_paths",
    "list_boot_programmer_interfaces",
]
