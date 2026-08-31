# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure RigRunner 0.16.4 procedure evidence.

The constants in this module describe constructor ordering recovered from one
exact held ELF.  They are an immutable interoperability/research receipt, not
an installer or migration state machine.  This module performs no I/O, grants
no network/device/write/recovery authority, and preserves unresolved condition
domains without turning observed vendor behavior into executor policy.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class RigRunnerLane(str, Enum):
    XILINX = "xilinx"
    TVXILINX = "tvxilinx"
    AMLOGIC = "amlogic"


class RigRunnerOperation(str, Enum):
    INSTALL = "install"
    UNINSTALL = "uninstall"


class StepKind(str, Enum):
    VALIDATE_INSTALLATION_PRECONDITIONS = "ValidateInstallationPreconditions"
    SET_SLEEP_MODE = "SetSleepMode"
    SEND_EMBEDDED_TARBALL = "SendEmbeddedTarball"
    EXTRACT_TARBALL = "ExtractTarball"
    UNLOCK_MINER = "UnlockMiner"
    INSTALL_LATEST_DROPBEAR = "InstallLatestDropbear"
    INSTALL_GESFTP_SERVER = "InstallGesftpServer"
    SAVE_POOL_CONFIG_FROM_STOCK = "SavePoolConfigFromStockFirmware"
    RUN_XILINX_BACKUP_MOUNT = "RunXilinxBackupMount"
    RUN_XILINX_NAND_BACKUP = "RunXilinxNandBackup"
    SEND_FILE = "SendFile"
    READ_NETWORK_CONFIG = "ReadNetworkConfig"
    WRITE_SETTINGS_TAR = "WriteSettingsTar"
    RUN_XILINX_SETUP_COMMANDS = "RunXilinxSetupCommands"
    REBOOT = "Reboot"
    POLL_UNTIL_HOST_ALIVE = "PollUntilHostAlive"
    APPLY_POOL_CONFIG_TO_UMC_OS = "ApplyPoolConfigToUmcOs"
    UPLOAD_LICENSE = "UploadLicense"
    STOP_CGMINER = "StopCgminer"
    KILL_BMMINER = "KillBmminer"
    DETECT_STOCK_CONFIG = "DetectStockConfig"
    RUN_AMLOGIC_SETUP_COMMANDS = "RunAmlogicSetupCommands"
    VALIDATE_UNINSTALLATION_PRECONDITIONS = "ValidateUninstallationPreconditions"
    SLEEP_BMS_MINER = "SleepBmsMiner"
    VERIFY_MINER_IDLE = "VerifyMinerIdle"
    SAVE_POOL_CONFIG_FROM_UMC_OS = "SavePoolConfigFromUmcOs"
    RUN_UNINSTALL_COMMANDS = "RunUninstallCommands"
    APPLY_POOL_CONFIG_TO_STOCK = "ApplyPoolConfigToStockFirmware"
    PREPARE_AMLOGIC_STOCK_AFTER_UNINSTALL = "PrepareAmlogicStockAfterUninstall"
    STOP_SYSLOGD = "StopSyslogd"
    RENAME_UBI_VOLUME = "RenameUbiVolume"
    LOCK_MINER = "LockMiner"


class ImplementationVariant(str, Enum):
    COMMON = "common"
    XILINX = "xilinx"
    TVXILINX = "tvxilinx"
    AMLOGIC = "amlogic"


class RawConditionOperator(str, Enum):
    U8_EQ = "u8_eq"
    OPAQUE_BINARY_PREDICATE = "opaque_binary_predicate"


class CompensationKind(str, Enum):
    NO_OP = "no_op"
    RESUME_IF_WAS_MINING_AND_SLEEP_APPLIED = "resume_if_was_mining_and_sleep_applied"


@dataclass(frozen=True)
class ArtifactEvidence:
    path: str
    size: int
    sha256: str
    source_checkout_component: str


@dataclass(frozen=True)
class ElfFdeEvidence:
    start: int
    end: int
    record: int


@dataclass(frozen=True)
class RawCondition:
    source_object: str
    source_offset: Optional[int]
    width_bits: Optional[int]
    operator: RawConditionOperator
    raw_value: Optional[int]
    evidence_va: int
    semantic_name: None = field(default=None, init=False)


@dataclass(frozen=True)
class PollUntilHostAliveEvidence:
    max_attempts: int
    max_attempts_store_va: int
    object_field_offset: int = field(default=0x30, init=False)
    object_field_width_bits: int = field(default=64, init=False)
    step_trait_vtable_va: int = field(default=0x22A02B0, init=False)
    forward_constructor_va: int = field(default=0x16B7EE0, init=False)
    forward_future_vtable_va: int = field(default=0x22A4A38, init=False)
    forward_poll_va: int = field(default=0x16B80B0, init=False)
    max_attempts_load_va: int = field(default=0x16B80F5, init=False)
    loop_limit_compare_va: int = field(default=0x16B9E32, init=False)
    per_attempt_timer_seconds: int = field(default=10, init=False)
    per_attempt_timer_literal_va: int = field(default=0x16B9E56, init=False)
    duration_constructor_va: int = field(default=0x1DBCE30, init=False)
    failure_format_compact_string_file_offset: int = field(default=0x186AB1, init=False)
    authorizes_executor_policy: bool = field(default=False, init=False)


@dataclass(frozen=True)
class ObservedBound:
    observation: str
    value: int
    unit: str
    evidence_va: int
    authorizes_executor_policy: bool = field(default=False, init=False)


@dataclass(frozen=True)
class CompensationEvidence:
    kind: CompensationKind
    constructor_va: int
    poll_va: int


@dataclass(frozen=True)
class StepEvidence:
    sequence_index: int
    kind: StepKind
    implementation_variant: ImplementationVariant
    append_va: int
    compensation: CompensationEvidence
    payload_name: Optional[str] = None
    constructor_discriminator: Optional[int] = None
    platform_argument: Optional[str] = None
    inner_strategy: Optional[str] = None
    condition: Optional[RawCondition] = None
    poll_until_host_alive: Optional[PollUntilHostAliveEvidence] = None
    observed_bounds: tuple[ObservedBound, ...] = ()


@dataclass(frozen=True)
class EvidenceAuthority:
    executable_policy_complete: bool = field(default=False, init=False)
    filesystem_io_authorized: bool = field(default=False, init=False)
    network_authorized: bool = field(default=False, init=False)
    device_io_authorized: bool = field(default=False, init=False)
    runtime_execution_authorized: bool = field(default=False, init=False)
    persistent_write_authorized: bool = field(default=False, init=False)
    recovery_execution_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class RigRunnerPlanEvidence:
    lane: RigRunnerLane
    operation: RigRunnerOperation
    builder_fde: ElfFdeEvidence
    steps: tuple[StepEvidence, ...]
    authority: EvidenceAuthority = field(default_factory=EvidenceAuthority)


RIGRUNNER_0_16_4_ARTIFACT = ArtifactEvidence(
    path=(
        "research/extractions/epic-rigrunner/2026-08-14-rigrunner-0.16.4/"
        "extracted/rig-runner-0.16.4.elf"
    ),
    size=36_816_480,
    sha256="3feb440d986c95056ebb17535ab41f660d13dcf5a475a5a1837de586933afe40",
    source_checkout_component="umc-utils-d086a04dad21ab24/28cf219/rig-runner-cli",
)

NO_OP_ROLLBACK_CONSTRUCTORS = (
    (
        StepKind.VALIDATE_INSTALLATION_PRECONDITIONS,
        ImplementationVariant.COMMON,
        0x16F92E0,
    ),
    (StepKind.SEND_EMBEDDED_TARBALL, ImplementationVariant.COMMON, 0x16EB130),
    (StepKind.EXTRACT_TARBALL, ImplementationVariant.COMMON, 0x16EA710),
    (StepKind.UNLOCK_MINER, ImplementationVariant.COMMON, 0x16E7040),
    (StepKind.INSTALL_LATEST_DROPBEAR, ImplementationVariant.COMMON, 0x16E6730),
    (StepKind.INSTALL_GESFTP_SERVER, ImplementationVariant.COMMON, 0x16E5F80),
    (StepKind.SAVE_POOL_CONFIG_FROM_STOCK, ImplementationVariant.COMMON, 0x16E4010),
    (StepKind.RUN_XILINX_BACKUP_MOUNT, ImplementationVariant.XILINX, 0x1712300),
    (StepKind.RUN_XILINX_NAND_BACKUP, ImplementationVariant.XILINX, 0x1711AA0),
    (StepKind.SEND_FILE, ImplementationVariant.COMMON, 0x16E3B70),
    (StepKind.READ_NETWORK_CONFIG, ImplementationVariant.COMMON, 0x16E08A0),
    (StepKind.WRITE_SETTINGS_TAR, ImplementationVariant.COMMON, 0x16D11F0),
    (StepKind.RUN_XILINX_SETUP_COMMANDS, ImplementationVariant.XILINX, 0x1710DD0),
    (StepKind.REBOOT, ImplementationVariant.COMMON, 0x16CFB10),
    (StepKind.POLL_UNTIL_HOST_ALIVE, ImplementationVariant.COMMON, 0x16B7F30),
    (StepKind.APPLY_POOL_CONFIG_TO_UMC_OS, ImplementationVariant.COMMON, 0x16AC2C0),
    (StepKind.UPLOAD_LICENSE, ImplementationVariant.COMMON, 0x16A18B0),
    (StepKind.INSTALL_LATEST_DROPBEAR, ImplementationVariant.TVXILINX, 0x17251B0),
    (StepKind.INSTALL_GESFTP_SERVER, ImplementationVariant.TVXILINX, 0x1724CC0),
    (
        StepKind.SAVE_POOL_CONFIG_FROM_STOCK,
        ImplementationVariant.TVXILINX,
        0x172C040,
    ),
    (StepKind.STOP_CGMINER, ImplementationVariant.TVXILINX, 0x172B9C0),
    (StepKind.WRITE_SETTINGS_TAR, ImplementationVariant.TVXILINX, 0x17269E0),
    (StepKind.REBOOT, ImplementationVariant.TVXILINX, 0x17262D0),
    (StepKind.KILL_BMMINER, ImplementationVariant.AMLOGIC, 0x17149F0),
    (StepKind.DETECT_STOCK_CONFIG, ImplementationVariant.COMMON, 0x16E29B0),
    (StepKind.RUN_AMLOGIC_SETUP_COMMANDS, ImplementationVariant.AMLOGIC, 0x1712DC0),
    (
        StepKind.VALIDATE_UNINSTALLATION_PRECONDITIONS,
        ImplementationVariant.COMMON,
        0x170F970,
    ),
    (StepKind.SLEEP_BMS_MINER, ImplementationVariant.COMMON, 0x170CC20),
    (StepKind.VERIFY_MINER_IDLE, ImplementationVariant.COMMON, 0x17069B0),
    (StepKind.SAVE_POOL_CONFIG_FROM_UMC_OS, ImplementationVariant.COMMON, 0x1704BD0),
    (StepKind.RUN_UNINSTALL_COMMANDS, ImplementationVariant.COMMON, 0x1704330),
    (StepKind.APPLY_POOL_CONFIG_TO_STOCK, ImplementationVariant.COMMON, 0x1701EF0),
    (StepKind.APPLY_POOL_CONFIG_TO_STOCK, ImplementationVariant.TVXILINX, 0x1731C80),
    (
        StepKind.PREPARE_AMLOGIC_STOCK_AFTER_UNINSTALL,
        ImplementationVariant.AMLOGIC,
        0x17194B0,
    ),
    (StepKind.STOP_SYSLOGD, ImplementationVariant.AMLOGIC, 0x1718D80),
    (StepKind.RENAME_UBI_VOLUME, ImplementationVariant.AMLOGIC, 0x1715C90),
    (StepKind.LOCK_MINER, ImplementationVariant.AMLOGIC, 0x1715610),
)
COMMON_SLEEP_COMPENSATION = CompensationEvidence(
    CompensationKind.RESUME_IF_WAS_MINING_AND_SLEEP_APPLIED,
    0x16EBA70,
    0x16EBCF0,
)
TVXILINX_SLEEP_COMPENSATION = CompensationEvidence(
    CompensationKind.RESUME_IF_WAS_MINING_AND_SLEEP_APPLIED,
    0x172DF20,
    0x172DF80,
)

VERIFY_IDLE_60_SECOND_OBSERVATION = ObservedBound(
    "verify_miner_idle_formatted_failure_boundary",
    60,
    "seconds",
    0x170A808,
)
SET_SLEEP_60_SECOND_OBSERVATION = ObservedBound(
    "set_sleep_mode_formatted_timeout_secs",
    60,
    "seconds",
    0x16F449A,
)


def _opaque_condition(evidence_va: int) -> RawCondition:
    return RawCondition(
        source_object="constructor_input",
        source_offset=None,
        width_bits=None,
        operator=RawConditionOperator.OPAQUE_BINARY_PREDICATE,
        raw_value=None,
        evidence_va=evidence_va,
    )


def _poll_until_host_alive(
    max_attempts: int,
    max_attempts_store_va: int,
) -> PollUntilHostAliveEvidence:
    return PollUntilHostAliveEvidence(
        max_attempts=max_attempts,
        max_attempts_store_va=max_attempts_store_va,
    )


def _no_op_compensation(
    kind: StepKind,
    implementation_variant: ImplementationVariant,
) -> CompensationEvidence:
    for candidate_kind, candidate_variant, constructor_va in NO_OP_ROLLBACK_CONSTRUCTORS:
        if candidate_kind == kind and candidate_variant == implementation_variant:
            return CompensationEvidence(
                kind=CompensationKind.NO_OP,
                constructor_va=constructor_va,
                poll_va=0x16E4050,
            )
    raise ValueError(
        "missing no-op rollback constructor evidence for "
        f"{implementation_variant.value}/{kind.value}"
    )


def _step(
    sequence_index: int,
    kind: StepKind,
    append_va: int,
    *,
    implementation_variant: ImplementationVariant = ImplementationVariant.COMMON,
    compensation: Optional[CompensationEvidence] = None,
    payload_name: Optional[str] = None,
    constructor_discriminator: Optional[int] = None,
    platform_argument: Optional[str] = None,
    inner_strategy: Optional[str] = None,
    condition: Optional[RawCondition] = None,
    poll_until_host_alive: Optional[PollUntilHostAliveEvidence] = None,
    observed_bounds: tuple[ObservedBound, ...] = (),
) -> StepEvidence:
    return StepEvidence(
        sequence_index=sequence_index,
        kind=kind,
        implementation_variant=implementation_variant,
        append_va=append_va,
        compensation=(
            compensation
            if compensation is not None
            else _no_op_compensation(kind, implementation_variant)
        ),
        payload_name=payload_name,
        constructor_discriminator=constructor_discriminator,
        platform_argument=platform_argument,
        inner_strategy=inner_strategy,
        condition=condition,
        poll_until_host_alive=poll_until_host_alive,
        observed_bounds=observed_bounds,
    )


XILINX_INSTALL = RigRunnerPlanEvidence(
    lane=RigRunnerLane.XILINX,
    operation=RigRunnerOperation.INSTALL,
    builder_fde=ElfFdeEvidence(0x1710350, 0x1710D74, 0xE0B87C),
    steps=(
        _step(1, StepKind.VALIDATE_INSTALLATION_PRECONDITIONS, 0x17103E7),
        _step(
            2,
            StepKind.SET_SLEEP_MODE,
            0x1710429,
            compensation=COMMON_SLEEP_COMPENSATION,
            observed_bounds=(SET_SLEEP_60_SECOND_OBSERVATION,),
        ),
        _step(3, StepKind.SEND_EMBEDDED_TARBALL, 0x17104F9),
        _step(4, StepKind.EXTRACT_TARBALL, 0x1710596),
        _step(
            5,
            StepKind.UNLOCK_MINER,
            0x17105FA,
            inner_strategy="unlock_miner/daemon_confused.rs",
        ),
        _step(6, StepKind.INSTALL_LATEST_DROPBEAR, 0x1710635),
        _step(7, StepKind.INSTALL_GESFTP_SERVER, 0x1710671),
        _step(8, StepKind.SAVE_POOL_CONFIG_FROM_STOCK, 0x17106AC),
        _step(
            9,
            StepKind.RUN_XILINX_BACKUP_MOUNT,
            0x1710700,
            implementation_variant=ImplementationVariant.XILINX,
            constructor_discriminator=0,
        ),
        _step(
            10,
            StepKind.RUN_XILINX_NAND_BACKUP,
            0x1710753,
            implementation_variant=ImplementationVariant.XILINX,
            constructor_discriminator=0,
        ),
        _step(11, StepKind.SEND_FILE, 0x17107FA, payload_name="kernel.itb"),
        _step(12, StepKind.SEND_FILE, 0x17108A5, payload_name="rootfs.itb"),
        _step(13, StepKind.READ_NETWORK_CONFIG, 0x17108EA),
        _step(14, StepKind.WRITE_SETTINGS_TAR, 0x1710917),
        _step(
            15,
            StepKind.RUN_XILINX_SETUP_COMMANDS,
            0x171095C,
            implementation_variant=ImplementationVariant.XILINX,
        ),
        _step(16, StepKind.REBOOT, 0x17109B1),
        _step(
            17,
            StepKind.POLL_UNTIL_HOST_ALIVE,
            0x1710A71,
            poll_until_host_alive=_poll_until_host_alive(15, 0x1710A45),
        ),
        _step(18, StepKind.APPLY_POOL_CONFIG_TO_UMC_OS, 0x1710ACE),
        _step(
            19,
            StepKind.UPLOAD_LICENSE,
            0x1710B18,
            condition=_opaque_condition(0x1710B18),
        ),
    ),
)


TVXILINX_INSTALL = RigRunnerPlanEvidence(
    lane=RigRunnerLane.TVXILINX,
    operation=RigRunnerOperation.INSTALL,
    builder_fde=ElfFdeEvidence(0x1725880, 0x1726277, 0xE0CC6C),
    steps=(
        _step(1, StepKind.VALIDATE_INSTALLATION_PRECONDITIONS, 0x1725917),
        _step(
            2,
            StepKind.SET_SLEEP_MODE,
            0x1725959,
            implementation_variant=ImplementationVariant.TVXILINX,
            compensation=TVXILINX_SLEEP_COMPENSATION,
        ),
        _step(3, StepKind.SEND_EMBEDDED_TARBALL, 0x1725A29),
        _step(4, StepKind.EXTRACT_TARBALL, 0x1725AC6),
        _step(
            5,
            StepKind.INSTALL_LATEST_DROPBEAR,
            0x1725B03,
            implementation_variant=ImplementationVariant.TVXILINX,
        ),
        _step(
            6,
            StepKind.INSTALL_GESFTP_SERVER,
            0x1725B3E,
            implementation_variant=ImplementationVariant.TVXILINX,
        ),
        _step(
            7,
            StepKind.SAVE_POOL_CONFIG_FROM_STOCK,
            0x1725B7A,
            implementation_variant=ImplementationVariant.TVXILINX,
        ),
        _step(
            8,
            StepKind.STOP_CGMINER,
            0x1725BB5,
            implementation_variant=ImplementationVariant.TVXILINX,
        ),
        _step(
            9,
            StepKind.RUN_XILINX_BACKUP_MOUNT,
            0x1725C09,
            implementation_variant=ImplementationVariant.XILINX,
            constructor_discriminator=1,
        ),
        _step(
            10,
            StepKind.RUN_XILINX_NAND_BACKUP,
            0x1725C5C,
            implementation_variant=ImplementationVariant.XILINX,
            constructor_discriminator=1,
        ),
        _step(11, StepKind.SEND_FILE, 0x1725D03, payload_name="kernel.itb"),
        _step(12, StepKind.SEND_FILE, 0x1725DAE, payload_name="rootfs.itb"),
        _step(13, StepKind.READ_NETWORK_CONFIG, 0x1725DF3),
        _step(
            14,
            StepKind.WRITE_SETTINGS_TAR,
            0x1725E20,
            implementation_variant=ImplementationVariant.TVXILINX,
        ),
        _step(
            15,
            StepKind.RUN_XILINX_SETUP_COMMANDS,
            0x1725E65,
            implementation_variant=ImplementationVariant.XILINX,
        ),
        _step(
            16,
            StepKind.REBOOT,
            0x1725EBA,
            implementation_variant=ImplementationVariant.TVXILINX,
        ),
        _step(
            17,
            StepKind.POLL_UNTIL_HOST_ALIVE,
            0x1725F7A,
            poll_until_host_alive=_poll_until_host_alive(15, 0x1725F4E),
        ),
        _step(18, StepKind.APPLY_POOL_CONFIG_TO_UMC_OS, 0x1725FD7),
        _step(
            19,
            StepKind.UPLOAD_LICENSE,
            0x1726021,
            condition=_opaque_condition(0x1726021),
        ),
    ),
)


AMLOGIC_INSTALL = RigRunnerPlanEvidence(
    lane=RigRunnerLane.AMLOGIC,
    operation=RigRunnerOperation.INSTALL,
    builder_fde=ElfFdeEvidence(0x1A94E30, 0x1A98A7D, 0xE3DED0),
    steps=(
        _step(
            1,
            StepKind.KILL_BMMINER,
            0x1A97593,
            implementation_variant=ImplementationVariant.AMLOGIC,
            condition=RawCondition(
                source_object="amlogic_install_future",
                source_offset=0x29B,
                width_bits=8,
                operator=RawConditionOperator.U8_EQ,
                raw_value=0,
                evidence_va=0x1A96764,
            ),
        ),
        _step(
            2,
            StepKind.VALIDATE_INSTALLATION_PRECONDITIONS,
            0x1A967E4,
            platform_argument="Amlogic",
        ),
        _step(
            3,
            StepKind.SET_SLEEP_MODE,
            0x1A96835,
            compensation=COMMON_SLEEP_COMPENSATION,
            observed_bounds=(SET_SLEEP_60_SECOND_OBSERVATION,),
        ),
        _step(4, StepKind.SEND_EMBEDDED_TARBALL, 0x1A96930),
        _step(5, StepKind.EXTRACT_TARBALL, 0x1A96A03),
        _step(
            6,
            StepKind.UNLOCK_MINER,
            0x1A96A7A,
            inner_strategy="unlock_miner/daemon_confused.rs",
            condition=RawCondition(
                source_object="amlogic_install_future",
                source_offset=0x29B,
                width_bits=8,
                operator=RawConditionOperator.U8_EQ,
                raw_value=2,
                evidence_va=0x1A96A27,
            ),
        ),
        _step(7, StepKind.INSTALL_LATEST_DROPBEAR, 0x1A96D77),
        _step(8, StepKind.INSTALL_GESFTP_SERVER, 0x1A96DC8),
        _step(9, StepKind.SAVE_POOL_CONFIG_FROM_STOCK, 0x1A96E14),
        _step(10, StepKind.SEND_FILE, 0x1A96EFA, payload_name="rootfs.ubifs"),
        _step(11, StepKind.SEND_FILE, 0x1A96FD8, payload_name="uboot_env.img"),
        _step(12, StepKind.DETECT_STOCK_CONFIG, 0x1A97020),
        _step(13, StepKind.READ_NETWORK_CONFIG, 0x1A9704D),
        _step(14, StepKind.WRITE_SETTINGS_TAR, 0x1A9707A),
        _step(
            15,
            StepKind.RUN_AMLOGIC_SETUP_COMMANDS,
            0x1A970B8,
            implementation_variant=ImplementationVariant.AMLOGIC,
        ),
        _step(16, StepKind.REBOOT, 0x1A970E6),
        _step(
            17,
            StepKind.POLL_UNTIL_HOST_ALIVE,
            0x1A971A7,
            poll_until_host_alive=_poll_until_host_alive(15, 0x1A9717A),
        ),
        _step(18, StepKind.APPLY_POOL_CONFIG_TO_UMC_OS, 0x1A971FC),
        _step(
            19,
            StepKind.UPLOAD_LICENSE,
            0x1A9726D,
            condition=_opaque_condition(0x1A9726D),
        ),
    ),
)


XILINX_UNINSTALL = RigRunnerPlanEvidence(
    lane=RigRunnerLane.XILINX,
    operation=RigRunnerOperation.UNINSTALL,
    builder_fde=ElfFdeEvidence(0x1712990, 0x1712D67, 0xE0BB98),
    steps=(
        _step(1, StepKind.VALIDATE_UNINSTALLATION_PRECONDITIONS, 0x1712A17),
        _step(2, StepKind.SLEEP_BMS_MINER, 0x1712A42),
        _step(
            3,
            StepKind.VERIFY_MINER_IDLE,
            0x1712A68,
            observed_bounds=(VERIFY_IDLE_60_SECOND_OBSERVATION,),
        ),
        _step(4, StepKind.SAVE_POOL_CONFIG_FROM_UMC_OS, 0x1712A8E),
        _step(5, StepKind.SEND_EMBEDDED_TARBALL, 0x1712B23),
        _step(6, StepKind.RUN_UNINSTALL_COMMANDS, 0x1712B72),
        _step(
            7,
            StepKind.POLL_UNTIL_HOST_ALIVE,
            0x1712BE5,
            poll_until_host_alive=_poll_until_host_alive(5, 0x1712BC3),
        ),
        _step(8, StepKind.APPLY_POOL_CONFIG_TO_STOCK, 0x1712C4F),
    ),
)


TVXILINX_UNINSTALL = RigRunnerPlanEvidence(
    lane=RigRunnerLane.TVXILINX,
    operation=RigRunnerOperation.UNINSTALL,
    builder_fde=ElfFdeEvidence(0x17317E0, 0x1731C20, 0xE0D1D0),
    steps=(
        _step(1, StepKind.VALIDATE_UNINSTALLATION_PRECONDITIONS, 0x1731866),
        _step(2, StepKind.SLEEP_BMS_MINER, 0x1731891),
        _step(
            3,
            StepKind.VERIFY_MINER_IDLE,
            0x17318B7,
            observed_bounds=(VERIFY_IDLE_60_SECOND_OBSERVATION,),
        ),
        _step(4, StepKind.SAVE_POOL_CONFIG_FROM_UMC_OS, 0x17318DD),
        _step(5, StepKind.SEND_EMBEDDED_TARBALL, 0x1731972),
        _step(6, StepKind.RUN_UNINSTALL_COMMANDS, 0x17319C1),
        _step(
            7,
            StepKind.POLL_UNTIL_HOST_ALIVE,
            0x1731A34,
            poll_until_host_alive=_poll_until_host_alive(5, 0x1731A12),
        ),
        _step(
            8,
            StepKind.APPLY_POOL_CONFIG_TO_STOCK,
            0x1731AF9,
            implementation_variant=ImplementationVariant.TVXILINX,
        ),
    ),
)


AMLOGIC_UNINSTALL = RigRunnerPlanEvidence(
    lane=RigRunnerLane.AMLOGIC,
    operation=RigRunnerOperation.UNINSTALL,
    builder_fde=ElfFdeEvidence(0x1715180, 0x17155B4, 0xE0BDD0),
    steps=(
        _step(1, StepKind.VALIDATE_UNINSTALLATION_PRECONDITIONS, 0x17151C8),
        _step(2, StepKind.SLEEP_BMS_MINER, 0x17151F5),
        _step(
            3,
            StepKind.VERIFY_MINER_IDLE,
            0x171521D,
            observed_bounds=(VERIFY_IDLE_60_SECOND_OBSERVATION,),
        ),
        _step(4, StepKind.SAVE_POOL_CONFIG_FROM_UMC_OS, 0x1715245),
        _step(5, StepKind.SEND_EMBEDDED_TARBALL, 0x17152D4),
        _step(6, StepKind.RUN_UNINSTALL_COMMANDS, 0x1715323),
        _step(
            7,
            StepKind.PREPARE_AMLOGIC_STOCK_AFTER_UNINSTALL,
            0x1715384,
            implementation_variant=ImplementationVariant.AMLOGIC,
        ),
        _step(
            8,
            StepKind.STOP_SYSLOGD,
            0x17153C9,
            implementation_variant=ImplementationVariant.AMLOGIC,
        ),
        _step(
            9,
            StepKind.RENAME_UBI_VOLUME,
            0x17153F3,
            implementation_variant=ImplementationVariant.AMLOGIC,
        ),
        _step(10, StepKind.APPLY_POOL_CONFIG_TO_STOCK, 0x171543C),
        _step(
            11,
            StepKind.LOCK_MINER,
            0x171547E,
            implementation_variant=ImplementationVariant.AMLOGIC,
        ),
    ),
)


ALL_RIGRUNNER_PLANS = (
    XILINX_INSTALL,
    TVXILINX_INSTALL,
    AMLOGIC_INSTALL,
    XILINX_UNINSTALL,
    TVXILINX_UNINSTALL,
    AMLOGIC_UNINSTALL,
)


def plan_for(
    lane: RigRunnerLane,
    operation: RigRunnerOperation,
) -> RigRunnerPlanEvidence:
    """Return one immutable evidence plan; this does not authorize execution."""

    for plan in ALL_RIGRUNNER_PLANS:
        if plan.lane == lane and plan.operation == operation:
            return plan
    raise ValueError(f"no RigRunner evidence plan for {lane.value}/{operation.value}")
