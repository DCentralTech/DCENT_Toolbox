# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

import hashlib
from dataclasses import FrozenInstanceError, asdict
from pathlib import Path

import pytest

from dcent_toolbox.core.rigrunner_procedure_evidence import (
    ALL_RIGRUNNER_PLANS,
    AMLOGIC_INSTALL,
    AMLOGIC_UNINSTALL,
    RIGRUNNER_0_16_4_ARTIFACT,
    TVXILINX_INSTALL,
    TVXILINX_UNINSTALL,
    XILINX_INSTALL,
    XILINX_UNINSTALL,
    CompensationKind,
    ImplementationVariant,
    RawConditionOperator,
    RigRunnerLane,
    RigRunnerOperation,
    plan_for,
)


PlanKey = tuple[str, str]
StepKey = tuple[str, str, int]
WORKSPACE_ROOT = Path(__file__).resolve().parents[3]


EXPECTED_FDES: dict[PlanKey, tuple[int, int, int]] = {
    ("xilinx", "install"): (0x1710350, 0x1710D74, 0xE0B87C),
    ("tvxilinx", "install"): (0x1725880, 0x1726277, 0xE0CC6C),
    ("amlogic", "install"): (0x1A94E30, 0x1A98A7D, 0xE3DED0),
    ("xilinx", "uninstall"): (0x1712990, 0x1712D67, 0xE0BB98),
    ("tvxilinx", "uninstall"): (0x17317E0, 0x1731C20, 0xE0D1D0),
    ("amlogic", "uninstall"): (0x1715180, 0x17155B4, 0xE0BDD0),
}


EXPECTED_ORDER: dict[PlanKey, tuple[tuple[str, int], ...]] = {
    ("xilinx", "install"): (
        ("ValidateInstallationPreconditions", 0x17103E7),
        ("SetSleepMode", 0x1710429),
        ("SendEmbeddedTarball", 0x17104F9),
        ("ExtractTarball", 0x1710596),
        ("UnlockMiner", 0x17105FA),
        ("InstallLatestDropbear", 0x1710635),
        ("InstallGesftpServer", 0x1710671),
        ("SavePoolConfigFromStockFirmware", 0x17106AC),
        ("RunXilinxBackupMount", 0x1710700),
        ("RunXilinxNandBackup", 0x1710753),
        ("SendFile", 0x17107FA),
        ("SendFile", 0x17108A5),
        ("ReadNetworkConfig", 0x17108EA),
        ("WriteSettingsTar", 0x1710917),
        ("RunXilinxSetupCommands", 0x171095C),
        ("Reboot", 0x17109B1),
        ("PollUntilHostAlive", 0x1710A71),
        ("ApplyPoolConfigToUmcOs", 0x1710ACE),
        ("UploadLicense", 0x1710B18),
    ),
    ("tvxilinx", "install"): (
        ("ValidateInstallationPreconditions", 0x1725917),
        ("SetSleepMode", 0x1725959),
        ("SendEmbeddedTarball", 0x1725A29),
        ("ExtractTarball", 0x1725AC6),
        ("InstallLatestDropbear", 0x1725B03),
        ("InstallGesftpServer", 0x1725B3E),
        ("SavePoolConfigFromStockFirmware", 0x1725B7A),
        ("StopCgminer", 0x1725BB5),
        ("RunXilinxBackupMount", 0x1725C09),
        ("RunXilinxNandBackup", 0x1725C5C),
        ("SendFile", 0x1725D03),
        ("SendFile", 0x1725DAE),
        ("ReadNetworkConfig", 0x1725DF3),
        ("WriteSettingsTar", 0x1725E20),
        ("RunXilinxSetupCommands", 0x1725E65),
        ("Reboot", 0x1725EBA),
        ("PollUntilHostAlive", 0x1725F7A),
        ("ApplyPoolConfigToUmcOs", 0x1725FD7),
        ("UploadLicense", 0x1726021),
    ),
    ("amlogic", "install"): (
        ("KillBmminer", 0x1A97593),
        ("ValidateInstallationPreconditions", 0x1A967E4),
        ("SetSleepMode", 0x1A96835),
        ("SendEmbeddedTarball", 0x1A96930),
        ("ExtractTarball", 0x1A96A03),
        ("UnlockMiner", 0x1A96A7A),
        ("InstallLatestDropbear", 0x1A96D77),
        ("InstallGesftpServer", 0x1A96DC8),
        ("SavePoolConfigFromStockFirmware", 0x1A96E14),
        ("SendFile", 0x1A96EFA),
        ("SendFile", 0x1A96FD8),
        ("DetectStockConfig", 0x1A97020),
        ("ReadNetworkConfig", 0x1A9704D),
        ("WriteSettingsTar", 0x1A9707A),
        ("RunAmlogicSetupCommands", 0x1A970B8),
        ("Reboot", 0x1A970E6),
        ("PollUntilHostAlive", 0x1A971A7),
        ("ApplyPoolConfigToUmcOs", 0x1A971FC),
        ("UploadLicense", 0x1A9726D),
    ),
    ("xilinx", "uninstall"): (
        ("ValidateUninstallationPreconditions", 0x1712A17),
        ("SleepBmsMiner", 0x1712A42),
        ("VerifyMinerIdle", 0x1712A68),
        ("SavePoolConfigFromUmcOs", 0x1712A8E),
        ("SendEmbeddedTarball", 0x1712B23),
        ("RunUninstallCommands", 0x1712B72),
        ("PollUntilHostAlive", 0x1712BE5),
        ("ApplyPoolConfigToStockFirmware", 0x1712C4F),
    ),
    ("tvxilinx", "uninstall"): (
        ("ValidateUninstallationPreconditions", 0x1731866),
        ("SleepBmsMiner", 0x1731891),
        ("VerifyMinerIdle", 0x17318B7),
        ("SavePoolConfigFromUmcOs", 0x17318DD),
        ("SendEmbeddedTarball", 0x1731972),
        ("RunUninstallCommands", 0x17319C1),
        ("PollUntilHostAlive", 0x1731A34),
        ("ApplyPoolConfigToStockFirmware", 0x1731AF9),
    ),
    ("amlogic", "uninstall"): (
        ("ValidateUninstallationPreconditions", 0x17151C8),
        ("SleepBmsMiner", 0x17151F5),
        ("VerifyMinerIdle", 0x171521D),
        ("SavePoolConfigFromUmcOs", 0x1715245),
        ("SendEmbeddedTarball", 0x17152D4),
        ("RunUninstallCommands", 0x1715323),
        ("PrepareAmlogicStockAfterUninstall", 0x1715384),
        ("StopSyslogd", 0x17153C9),
        ("RenameUbiVolume", 0x17153F3),
        ("ApplyPoolConfigToStockFirmware", 0x171543C),
        ("LockMiner", 0x171547E),
    ),
}


def _plan_key(plan: object) -> PlanKey:
    return (plan.lane.value, plan.operation.value)  # type: ignore[attr-defined]


def _step_key(plan_key: PlanKey, index: int) -> StepKey:
    return (plan_key[0], plan_key[1], index)


def test_exact_artifact_receipt() -> None:
    assert asdict(RIGRUNNER_0_16_4_ARTIFACT) == {
        "path": (
            "research/extractions/epic-rigrunner/"
            "2026-08-14-rigrunner-0.16.4/extracted/rig-runner-0.16.4.elf"
        ),
        "size": 36_816_480,
        "sha256": ("3feb440d986c95056ebb17535ab41f660d13dcf5a475a5a1837de586933afe40"),
        "source_checkout_component": ("umc-utils-d086a04dad21ab24/28cf219/rig-runner-cli"),
    }


def test_poll_until_host_alive_semantics_match_held_elf_when_present() -> None:
    artifact = WORKSPACE_ROOT / RIGRUNNER_0_16_4_ARTIFACT.path
    if not artifact.is_file():
        pytest.skip("held RigRunner ELF is not present in this checkout")

    blob = artifact.read_bytes()
    assert len(blob) == RIGRUNNER_0_16_4_ARTIFACT.size
    assert hashlib.sha256(blob).hexdigest() == RIGRUNNER_0_16_4_ARTIFACT.sha256

    def text_bytes(va: int, size: int) -> bytes:
        # The held PIE's executable PT_LOAD maps file offsets at VA - 0x1000.
        return blob[va - 0x1000 : va - 0x1000 + size]

    for store_va in (0x1710A45, 0x1725F4E, 0x1A9717A):
        assert text_bytes(store_va, 8) == bytes.fromhex("48c740300f000000")
    for store_va in (0x1712BC3, 0x1731A12):
        assert text_bytes(store_va, 8) == bytes.fromhex("48c7403005000000")

    assert text_bytes(0x16B80F5, 4) == bytes.fromhex("488b7630")
    assert text_bytes(0x16B9E32, 9) == bytes.fromhex("4839c80f83ae050000")
    assert text_bytes(0x16B9E4E, 20) == bytes.fromhex("488dbc2490000000be0a00000031d2e8ce2f7000")
    assert text_bytes(0x1DBCE54, 3) == bytes.fromhex("4d01ef")
    assert text_bytes(0x1DBCE66, 3) == bytes.fromhex("4401e5")
    failure_format = b"\x15Failed to connect to \xc0\x07 after \xc0\x09 attempts"
    # This compact string receipt is a raw ELF file offset, not a virtual address.
    assert blob[0x186AB1 : 0x186AB1 + len(failure_format)] == failure_format


def test_six_exact_plan_fdes_and_ordered_append_sites() -> None:
    plans = {_plan_key(plan): plan for plan in ALL_RIGRUNNER_PLANS}
    assert tuple(plans) == tuple(EXPECTED_FDES)
    assert len(plans) == 6

    for key, plan in plans.items():
        assert (
            plan.builder_fde.start,
            plan.builder_fde.end,
            plan.builder_fde.record,
        ) == EXPECTED_FDES[key]
        assert (
            tuple((step.kind.value, step.append_va) for step in plan.steps) == EXPECTED_ORDER[key]
        )
        assert tuple(step.sequence_index for step in plan.steps) == tuple(
            range(1, len(plan.steps) + 1)
        )


def test_every_step_field_matches_the_literal_evidence_contract() -> None:
    variants: dict[StepKey, str] = {
        ("xilinx", "install", 9): "xilinx",
        ("xilinx", "install", 10): "xilinx",
        ("xilinx", "install", 15): "xilinx",
        ("tvxilinx", "install", 2): "tvxilinx",
        ("tvxilinx", "install", 5): "tvxilinx",
        ("tvxilinx", "install", 6): "tvxilinx",
        ("tvxilinx", "install", 7): "tvxilinx",
        ("tvxilinx", "install", 8): "tvxilinx",
        ("tvxilinx", "install", 9): "xilinx",
        ("tvxilinx", "install", 10): "xilinx",
        ("tvxilinx", "install", 14): "tvxilinx",
        ("tvxilinx", "install", 15): "xilinx",
        ("tvxilinx", "install", 16): "tvxilinx",
        ("amlogic", "install", 1): "amlogic",
        ("amlogic", "install", 15): "amlogic",
        ("tvxilinx", "uninstall", 8): "tvxilinx",
        ("amlogic", "uninstall", 7): "amlogic",
        ("amlogic", "uninstall", 8): "amlogic",
        ("amlogic", "uninstall", 9): "amlogic",
        ("amlogic", "uninstall", 11): "amlogic",
    }
    payloads: dict[StepKey, str] = {
        ("xilinx", "install", 11): "kernel.itb",
        ("xilinx", "install", 12): "rootfs.itb",
        ("tvxilinx", "install", 11): "kernel.itb",
        ("tvxilinx", "install", 12): "rootfs.itb",
        ("amlogic", "install", 10): "rootfs.ubifs",
        ("amlogic", "install", 11): "uboot_env.img",
    }
    discriminators: dict[StepKey, int] = {
        ("xilinx", "install", 9): 0,
        ("xilinx", "install", 10): 0,
        ("tvxilinx", "install", 9): 1,
        ("tvxilinx", "install", 10): 1,
    }
    platforms: dict[StepKey, str] = {
        ("amlogic", "install", 2): "Amlogic",
    }
    strategies: dict[StepKey, str] = {
        ("xilinx", "install", 5): "unlock_miner/daemon_confused.rs",
        ("amlogic", "install", 6): "unlock_miner/daemon_confused.rs",
    }
    conditions: dict[StepKey, tuple[object, ...]] = {
        ("xilinx", "install", 19): (
            "constructor_input",
            None,
            None,
            "opaque_binary_predicate",
            None,
            0x1710B18,
            None,
        ),
        ("tvxilinx", "install", 19): (
            "constructor_input",
            None,
            None,
            "opaque_binary_predicate",
            None,
            0x1726021,
            None,
        ),
        ("amlogic", "install", 1): (
            "amlogic_install_future",
            0x29B,
            8,
            "u8_eq",
            0,
            0x1A96764,
            None,
        ),
        ("amlogic", "install", 6): (
            "amlogic_install_future",
            0x29B,
            8,
            "u8_eq",
            2,
            0x1A96A27,
            None,
        ),
        ("amlogic", "install", 19): (
            "constructor_input",
            None,
            None,
            "opaque_binary_predicate",
            None,
            0x1A9726D,
            None,
        ),
    }
    poll_policies: dict[StepKey, tuple[object, ...]] = {
        ("xilinx", "install", 17): (15, 0x1710A45),
        ("tvxilinx", "install", 17): (15, 0x1725F4E),
        ("amlogic", "install", 17): (15, 0x1A9717A),
        ("xilinx", "uninstall", 7): (5, 0x1712BC3),
        ("tvxilinx", "uninstall", 7): (5, 0x1731A12),
    }
    bounds: dict[StepKey, tuple[tuple[object, ...], ...]] = {
        ("xilinx", "install", 2): (
            (
                "set_sleep_mode_formatted_timeout_secs",
                60,
                "seconds",
                0x16F449A,
                False,
            ),
        ),
        ("amlogic", "install", 3): (
            (
                "set_sleep_mode_formatted_timeout_secs",
                60,
                "seconds",
                0x16F449A,
                False,
            ),
        ),
        ("xilinx", "uninstall", 3): (
            (
                "verify_miner_idle_formatted_failure_boundary",
                60,
                "seconds",
                0x170A808,
                False,
            ),
        ),
        ("tvxilinx", "uninstall", 3): (
            (
                "verify_miner_idle_formatted_failure_boundary",
                60,
                "seconds",
                0x170A808,
                False,
            ),
        ),
        ("amlogic", "uninstall", 3): (
            (
                "verify_miner_idle_formatted_failure_boundary",
                60,
                "seconds",
                0x170A808,
                False,
            ),
        ),
    }
    no_op_constructors: dict[tuple[str, str], int] = {
        ("ValidateInstallationPreconditions", "common"): 0x16F92E0,
        ("SendEmbeddedTarball", "common"): 0x16EB130,
        ("ExtractTarball", "common"): 0x16EA710,
        ("UnlockMiner", "common"): 0x16E7040,
        ("InstallLatestDropbear", "common"): 0x16E6730,
        ("InstallGesftpServer", "common"): 0x16E5F80,
        ("SavePoolConfigFromStockFirmware", "common"): 0x16E4010,
        ("RunXilinxBackupMount", "xilinx"): 0x1712300,
        ("RunXilinxNandBackup", "xilinx"): 0x1711AA0,
        ("SendFile", "common"): 0x16E3B70,
        ("ReadNetworkConfig", "common"): 0x16E08A0,
        ("WriteSettingsTar", "common"): 0x16D11F0,
        ("RunXilinxSetupCommands", "xilinx"): 0x1710DD0,
        ("Reboot", "common"): 0x16CFB10,
        ("PollUntilHostAlive", "common"): 0x16B7F30,
        ("ApplyPoolConfigToUmcOs", "common"): 0x16AC2C0,
        ("UploadLicense", "common"): 0x16A18B0,
        ("InstallLatestDropbear", "tvxilinx"): 0x17251B0,
        ("InstallGesftpServer", "tvxilinx"): 0x1724CC0,
        ("SavePoolConfigFromStockFirmware", "tvxilinx"): 0x172C040,
        ("StopCgminer", "tvxilinx"): 0x172B9C0,
        ("WriteSettingsTar", "tvxilinx"): 0x17269E0,
        ("Reboot", "tvxilinx"): 0x17262D0,
        ("KillBmminer", "amlogic"): 0x17149F0,
        ("DetectStockConfig", "common"): 0x16E29B0,
        ("RunAmlogicSetupCommands", "amlogic"): 0x1712DC0,
        ("ValidateUninstallationPreconditions", "common"): 0x170F970,
        ("SleepBmsMiner", "common"): 0x170CC20,
        ("VerifyMinerIdle", "common"): 0x17069B0,
        ("SavePoolConfigFromUmcOs", "common"): 0x1704BD0,
        ("RunUninstallCommands", "common"): 0x1704330,
        ("ApplyPoolConfigToStockFirmware", "common"): 0x1701EF0,
        ("ApplyPoolConfigToStockFirmware", "tvxilinx"): 0x1731C80,
        ("PrepareAmlogicStockAfterUninstall", "amlogic"): 0x17194B0,
        ("StopSyslogd", "amlogic"): 0x1718D80,
        ("RenameUbiVolume", "amlogic"): 0x1715C90,
        ("LockMiner", "amlogic"): 0x1715610,
    }
    resume_compensations: dict[StepKey, tuple[int, int]] = {
        ("xilinx", "install", 2): (0x16EBA70, 0x16EBCF0),
        ("tvxilinx", "install", 2): (0x172DF20, 0x172DF80),
        ("amlogic", "install", 3): (0x16EBA70, 0x16EBCF0),
    }

    for plan in ALL_RIGRUNNER_PLANS:
        plan_key = _plan_key(plan)
        for step in plan.steps:
            key = _step_key(plan_key, step.sequence_index)
            assert step.implementation_variant.value == variants.get(key, "common")
            assert step.payload_name == payloads.get(key)
            assert step.constructor_discriminator == discriminators.get(key)
            assert step.platform_argument == platforms.get(key)
            assert step.inner_strategy == strategies.get(key)

            condition = step.condition
            actual_condition = None
            if condition is not None:
                actual_condition = (
                    condition.source_object,
                    condition.source_offset,
                    condition.width_bits,
                    condition.operator.value,
                    condition.raw_value,
                    condition.evidence_va,
                    condition.semantic_name,
                )
            assert actual_condition == conditions.get(key)

            poll = step.poll_until_host_alive
            if key in poll_policies:
                assert poll is not None
                assert (poll.max_attempts, poll.max_attempts_store_va) == poll_policies[key]
                assert asdict(poll) == {
                    "max_attempts": poll_policies[key][0],
                    "max_attempts_store_va": poll_policies[key][1],
                    "object_field_offset": 0x30,
                    "object_field_width_bits": 64,
                    "step_trait_vtable_va": 0x22A02B0,
                    "forward_constructor_va": 0x16B7EE0,
                    "forward_future_vtable_va": 0x22A4A38,
                    "forward_poll_va": 0x16B80B0,
                    "max_attempts_load_va": 0x16B80F5,
                    "loop_limit_compare_va": 0x16B9E32,
                    "per_attempt_timer_seconds": 10,
                    "per_attempt_timer_literal_va": 0x16B9E56,
                    "duration_constructor_va": 0x1DBCE30,
                    "failure_format_compact_string_file_offset": 0x186AB1,
                    "authorizes_executor_policy": False,
                }
            else:
                assert poll is None
            assert tuple(
                (
                    item.observation,
                    item.value,
                    item.unit,
                    item.evidence_va,
                    item.authorizes_executor_policy,
                )
                for item in step.observed_bounds
            ) == bounds.get(key, ())

            if key in resume_compensations:
                assert step.compensation.kind == (
                    CompensationKind.RESUME_IF_WAS_MINING_AND_SLEEP_APPLIED
                )
                assert (
                    step.compensation.constructor_va,
                    step.compensation.poll_va,
                ) == resume_compensations[key]
            else:
                assert step.compensation.kind == CompensationKind.NO_OP
                assert (
                    step.compensation.constructor_va
                    == no_op_constructors[(step.kind.value, step.implementation_variant.value)]
                )
                assert step.compensation.poll_va == 0x16E4050


def test_all_authority_is_explicitly_default_false_and_plans_are_frozen() -> None:
    expected_authority = {
        "executable_policy_complete": False,
        "filesystem_io_authorized": False,
        "network_authorized": False,
        "device_io_authorized": False,
        "runtime_execution_authorized": False,
        "persistent_write_authorized": False,
        "recovery_execution_authorized": False,
    }
    for plan in ALL_RIGRUNNER_PLANS:
        assert asdict(plan.authority) == expected_authority
        with pytest.raises(FrozenInstanceError):
            plan.authority.network_authorized = True  # type: ignore[misc]
        with pytest.raises(FrozenInstanceError):
            plan.steps[0].append_va = 0  # type: ignore[misc]


def test_lookup_is_pure_identity_over_the_six_static_plans() -> None:
    expected = {
        (RigRunnerLane.XILINX, RigRunnerOperation.INSTALL): XILINX_INSTALL,
        (RigRunnerLane.TVXILINX, RigRunnerOperation.INSTALL): TVXILINX_INSTALL,
        (RigRunnerLane.AMLOGIC, RigRunnerOperation.INSTALL): AMLOGIC_INSTALL,
        (RigRunnerLane.XILINX, RigRunnerOperation.UNINSTALL): XILINX_UNINSTALL,
        (RigRunnerLane.TVXILINX, RigRunnerOperation.UNINSTALL): (TVXILINX_UNINSTALL),
        (RigRunnerLane.AMLOGIC, RigRunnerOperation.UNINSTALL): AMLOGIC_UNINSTALL,
    }
    for key, expected_plan in expected.items():
        assert plan_for(*key) is expected_plan


def test_contract_enums_do_not_assign_policy_names_to_raw_fields() -> None:
    assert set(RawConditionOperator) == {
        RawConditionOperator.U8_EQ,
        RawConditionOperator.OPAQUE_BINARY_PREDICATE,
    }
    assert set(ImplementationVariant) == {
        ImplementationVariant.COMMON,
        ImplementationVariant.XILINX,
        ImplementationVariant.TVXILINX,
        ImplementationVariant.AMLOGIC,
    }
