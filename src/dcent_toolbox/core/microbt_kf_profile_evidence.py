# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Immutable MicroBT H616/KF profile evidence from one held data partition.

This module is a pure research receipt.  It preserves exact vendor profile
observations and their provenance without turning them into miner defaults or
driver policy.  It performs no I/O and grants no runtime, UART, device, power,
voltage, update, or mining authority.

The source artifact is the plaintext ext4 ``data`` partition from the held
WhatsMiner H616 IMAGEWTY image.  Numeric strings in power curves are retained
as raw tokens where their complete semantics or units are not established.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


RawFields = tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class ArtifactEvidence:
    path: str
    size: int
    sha256: str
    container_format: str
    firmware_version: str
    firmware_version_path: str


@dataclass(frozen=True)
class ProfileCensus:
    btminer_profile_count: int
    power_curve_profile_count: int
    psu_profile_count: int
    platform_profile_count: int
    chip_id_counts: tuple[tuple[str, int], ...]
    baud_rate_counts: tuple[tuple[int, int], ...]
    board_count_counts: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class KfMinerProfileObservation:
    inner_path: str
    miner_type: str
    chip_id: str
    raw_options: RawFields


@dataclass(frozen=True)
class RawPowerCurveObservation:
    inner_path: str
    raw_common: RawFields
    option_section: str
    raw_section_options: RawFields
    section: str
    raw_rows: RawFields
    vendor_field_comment: Optional[str] = None
    field_semantics_complete: bool = field(default=False, init=False)
    units_complete: bool = field(default=False, init=False)


@dataclass(frozen=True)
class PsuProfileObservation:
    inner_path: str
    name: str
    raw_common: RawFields


@dataclass(frozen=True)
class PlatformProfileObservation:
    inner_path: str
    raw_common: RawFields
    raw_gpio: RawFields
    raw_gpio_board3: RawFields
    raw_gpio_board4: RawFields


@dataclass(frozen=True)
class InitSequenceObservation:
    inner_path: str
    ordered_shell_observations: tuple[str, ...]
    exact_called_function_bodies_recovered: bool = field(default=False, init=False)


@dataclass(frozen=True)
class EvidenceConflict:
    field_name: str
    exact_identity: str
    primary_path: str
    primary_artifact_sha256: str
    primary_value: str
    secondary_path: str
    secondary_artifact_sha256: str
    secondary_line: int
    secondary_value: str
    resolution: str


@dataclass(frozen=True)
class ProtocolEvidenceBoundary:
    chip_id: str
    observed_profile_baud_rates: tuple[int, ...]
    kf1950_wire_contract_is_transferable: None = field(default=None, init=False)
    uart_frame_verified_for_chip: bool = field(default=False, init=False)
    crc_verified_for_chip: bool = field(default=False, init=False)
    init_sequence_verified_for_chip: bool = field(default=False, init=False)
    nonce_path_verified_for_chip: bool = field(default=False, init=False)


@dataclass(frozen=True)
class EvidenceAuthority:
    runtime_profile_selection_authorized: bool = field(default=False, init=False)
    uart_transmit_authorized: bool = field(default=False, init=False)
    device_io_authorized: bool = field(default=False, init=False)
    filesystem_io_authorized: bool = field(default=False, init=False)
    power_control_authorized: bool = field(default=False, init=False)
    voltage_control_authorized: bool = field(default=False, init=False)
    firmware_update_authorized: bool = field(default=False, init=False)
    mining_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class MicrobtKfProfileEvidence:
    artifact: ArtifactEvidence
    census: ProfileCensus
    psu_profile_paths: tuple[str, ...]
    platform_profile_paths: tuple[str, ...]
    selected_kf1978_profiles: tuple[KfMinerProfileObservation, ...]
    selected_power_curves: tuple[RawPowerCurveObservation, ...]
    selected_psu_profiles: tuple[PsuProfileObservation, ...]
    selected_platform_profiles: tuple[PlatformProfileObservation, ...]
    init_sequences: tuple[InitSequenceObservation, ...]
    conflicts: tuple[EvidenceConflict, ...]
    protocol_boundary: ProtocolEvidenceBoundary
    authority: EvidenceAuthority = field(default_factory=EvidenceAuthority)


H616_DATA_ARTIFACT = ArtifactEvidence(
    path=(
        "research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/"
        "imagewty_unpacked/32_data.fex"
    ),
    size=8_388_608,
    sha256="829a2b192e9a57d43029f77d67dad602b8df2eb60483ad1830d35e5c02e538f4",
    container_format="ext4",
    firmware_version="20240124.11.Rel",
    firmware_version_path="etc/microbt_release",
)


H616_DATA_CENSUS = ProfileCensus(
    btminer_profile_count=229,
    power_curve_profile_count=229,
    psu_profile_count=35,
    platform_profile_count=23,
    chip_id_counts=(
        ("0x1930", 55),
        ("0x1950", 22),
        ("0x1958", 7),
        ("0x1960", 20),
        ("0x1968", 49),
        ("0x1970", 3),
        ("0x1973", 23),
        ("0x1978", 47),
        ("0x1980", 3),
    ),
    baud_rate_counts=((6_000_000, 22), (9_000_000, 6), (12_000_000, 201)),
    board_count_counts=((3, 174), (4, 55)),
)


PSU_PROFILE_PATHS = tuple(
    f"etc/config/psu/{name}"
    for name in (
        "DCDC-12-2200-E_0",
        "P0_0",
        "P20-12-3600-E_0",
        "P21-12-3300-E_4",
        "P21-12-3600-D_0",
        "P21-12-3600-D_5",
        "P21-12-3600-E_0",
        "P21-14-3600-D_0",
        "P22-12-3300-C_0",
        "P22-12-3600-C_0",
        "P22-14-3300-C_0",
        "P22-14-3600-C_0",
        "P221B_0",
        "P221C_0",
        "P222B_0",
        "P222C_0",
        "P231A_0",
        "P231B_0",
        "P232B_0",
        "P30h-48-7000-B_0",
        "P353B_0",
        "P463B_0",
        "P467A_0",
        "P467B_0",
        "P5-12-2200-E_0",
        "P554A_0",
        "P554B_0",
        "P555B_0",
        "P555C_0",
        "P564B_0",
        "P564Y_0",
        "P574B_0",
        "P574Y_0",
        "P663B_0",
        "P737B_0",
    )
)


PLATFORM_PROFILE_PATHS = tuple(
    f"etc/config/platform/{name}"
    for name in (
        "H3.CB2",
        "H616.CB6.V1",
        "H616.CB6.V10",
        "H616.CB6.V12",
        "H616.CB6.V5",
        "H616.CB6.V7",
        "H616.CB6.V9",
        "H616.unknow",
        "H6OS.CB4.V10",
        "H6OS.CB4.V101",
        "H6OS.CB4.V12",
        "H6OS.CB4.V2",
        "H6OS.CB4.V5",
        "H6OS.CB4.V6",
        "H6OS.CB4.V7",
        "H6OS.CB4.V8",
        "H6OS.CB5.V1",
        "H6OS.CB5.V10",
        "H6OS.CB5.V5",
        "H6OS.unknow",
        "ZYNQ.V10",
        "ZYNQ.V12",
        "ZYNQ.V20",
    )
)


SELECTED_KF1978_PROFILES = (
    KfMinerProfileObservation(
        inner_path="etc/config/btminer.default.m60s.vk10",
        miner_type="M60SVK10",
        chip_id="0x1978",
        raw_options=(
            ("baud_rate", "6000000"),
            ("detect_extend", "12000000"),
            ("board_num", "3"),
            ("chip_num", "215"),
            ("chip_column_num", "5"),
            ("cool_temp", "35"),
            ("fan_size_cm", "14"),
        ),
    ),
    KfMinerProfileObservation(
        inner_path="etc/config/btminer.default.m60.vk10",
        miner_type="M60VK10",
        chip_id="0x1978",
        raw_options=(
            ("baud_rate", "6000000"),
            ("detect_extend", "12000000"),
            ("board_num", "3"),
            ("chip_num", "164"),
            ("chip_column_num", "4"),
            ("cool_temp", "35"),
            ("pre_heat_temp", "25"),
            ("pre_heat_end_freq", "210"),
            ("pre_heat_timeout", "300"),
            ("fan_size_cm", "14"),
        ),
    ),
    KfMinerProfileObservation(
        inner_path="etc/config/btminer.default.m56s++.vk40",
        miner_type="M56S++VK40",
        chip_id="0x1978",
        raw_options=(
            ("cool_mode", "2"),
            ("baud_rate", "12000000"),
            ("board_num", "4"),
            ("slot_link", "0:1 2:3"),
            ("chip_num", "132"),
            ("chip_column_num", "3"),
            ("temp_slot1_map", "0"),
            ("temp_slot3_map", "2"),
            ("eeprom_slot1_map", "0"),
            ("eeprom_slot3_map", "2"),
            ("cool_temp", "30"),
            ("pre_heat_temp", "25"),
            ("pre_heat_end_freq", "210"),
            ("pre_heat_timeout", "300"),
            ("fan_size_cm", "14"),
        ),
    ),
    KfMinerProfileObservation(
        inner_path="etc/config/btminer.default.m63s.vk30",
        miner_type="M63SVK30",
        chip_id="0x1978",
        raw_options=(
            ("cool_mode", "3"),
            ("baud_rate", "6000000"),
            ("detect_extend", "12000000"),
            ("board_num", "4"),
            ("slot_link", "0:1 2:3"),
            ("chip_num", "370"),
            ("chip_column_num", "5"),
            ("temp_slot1_map", "0"),
            ("temp_slot3_map", "2"),
            ("eeprom_slot1_map", "0"),
            ("eeprom_slot3_map", "2"),
            ("cool_temp", "30"),
        ),
    ),
    KfMinerProfileObservation(
        inner_path="etc/config/btminer.default.m66s.vk40",
        miner_type="M66SVK40",
        chip_id="0x1978",
        raw_options=(
            ("cool_mode", "2"),
            ("baud_rate", "6000000"),
            ("detect_extend", "12000000"),
            ("board_num", "4"),
            ("slot_link", "0:1 2:3"),
            ("chip_num", "240"),
            ("chip_column_num", "5"),
            ("temp_slot1_map", "0"),
            ("temp_slot3_map", "2"),
            ("eeprom_slot1_map", "0"),
            ("eeprom_slot3_map", "2"),
            ("cool_temp", "30"),
            ("fan_size_cm", "14"),
        ),
    ),
)


SELECTED_POWER_CURVES = (
    RawPowerCurveObservation(
        inner_path="etc/config/powers.default.m60s.vk10",
        raw_common=(("version", "2"), ("board_temp_protect", "83")),
        option_section="power_PXX1X",
        raw_section_options=(("config", "config"),),
        section="config",
        raw_rows=(
            ("bin1v1_A", "61.4 1160 80 97 0000 18.7"),
            ("bin6v1_E", "61.4 1210 76 97 0000 18.7"),
            ("bin1", "61.4 1200 70 97 0000 18.7"),
        ),
    ),
    RawPowerCurveObservation(
        inner_path="etc/config/powers.default.m63s.vk30",
        raw_common=(
            ("chip_temp_protect", "120"),
            ("board_temp_protect", "75"),
            ("board_temp_overheat", "80"),
            ("ft_chip_temp_warn", "95"),
            ("hp_ft_chip_temp_warn", "105"),
            ("version", "2"),
        ),
        option_section="power_PXX4X",
        raw_section_options=(
            ("voltage_boot", "4500"),
            ("voltage_boot_high", "4700"),
            ("config", "config"),
        ),
        section="config",
        raw_rows=(
            ("bin1", "91 4400 50 97 0000 18.7"),
            ("hp_bin1", "100 4600 50 97 9400 0.0"),
            ("lp_bin1", "80 4200 50 97 5000 0.0"),
        ),
        vendor_field_comment="freq voltage_target voltage_limit chip_temp board_temp",
    ),
)


SELECTED_PSU_PROFILES = (
    PsuProfileObservation(
        inner_path="etc/config/psu/P221B_0",
        name="P221B",
        raw_common=(
            ("has_pin", "1"),
            ("has_iin", "1"),
            ("has_iout", "1"),
            ("voltage_min", "1050"),
            ("voltage_limit", "1400"),
            ("voltage_max", "1450"),
            ("voltage_step", "1"),
            ("voltage_boot", "1300"),
            ("voltage_boot_high", "1400"),
            ("power_limit", "3600"),
            ("power_max", "3800"),
            ("iout_limit", "295.0"),
            ("iout_max", "305.0"),
            ("iin_limit", "16.8"),
            ("iin_max", "17.6"),
            ("efficiency", "0.96"),
        ),
    ),
    PsuProfileObservation(
        inner_path="etc/config/psu/P222B_0",
        name="P222B",
        raw_common=(
            ("has_pin", "1"),
            ("has_iin", "1"),
            ("has_iout", "1"),
            ("voltage_min", "1150"),
            ("voltage_limit", "1500"),
            ("voltage_max", "1550"),
            ("voltage_step", "1"),
            ("voltage_boot", "1350"),
            ("voltage_boot_high", "1450"),
            ("power_limit", "3600"),
            ("power_max", "3800"),
            ("iout_limit", "295.0"),
            ("iout_max", "305.0"),
            ("iin_limit", "16.8"),
            ("iin_max", "17.6"),
            ("efficiency", "0.96"),
        ),
    ),
    PsuProfileObservation(
        inner_path="etc/config/psu/P463B_0",
        name="P463B",
        raw_common=(
            ("has_pin", "1"),
            ("has_iin", "1"),
            ("has_iout", "1"),
            ("phases", "3"),
            ("voltage_min", "2100"),
            ("voltage_limit", "3100"),
            ("voltage_max", "3100"),
            ("voltage_step", "2"),
            ("voltage_boot", "2600"),
            ("voltage_boot_high", "2800"),
            ("power_limit", "5700"),
            ("power_limit_hp", "8000"),
            ("power_max", "8400"),
            ("iout_limit", "305.0"),
            ("iout_max", "320.0"),
            ("iin_limit", "16"),
            ("iin_max", "16.8"),
            ("efficiency", "0.96"),
        ),
    ),
    PsuProfileObservation(
        inner_path="etc/config/psu/P467B_0",
        name="P467B",
        raw_common=(
            ("has_pin", "1"),
            ("has_iin", "1"),
            ("has_iout", "1"),
            ("phases", "3"),
            ("voltage_min", "2400"),
            ("voltage_limit", "3400"),
            ("voltage_max", "3400"),
            ("voltage_step", "2"),
            ("voltage_boot", "2800"),
            ("voltage_boot_high", "3000"),
            ("power_limit", "5700"),
            ("power_limit_hp", "8000"),
            ("power_max", "8400"),
            ("iout_limit", "305.0"),
            ("iout_max", "320.0"),
            ("iin_limit", "16"),
            ("iin_max", "16.8"),
            ("efficiency", "0.96"),
        ),
    ),
)


SELECTED_PLATFORM_PROFILES = (
    PlatformProfileObservation(
        inner_path="etc/config/platform/H616.CB6.V10",
        raw_common=(
            ("platform", "H616"),
            ("name", "CB6"),
            ("version", "10"),
            ("has_env_temp", "1"),
            ("has_env_humidity", "0"),
        ),
        raw_gpio=(
            ("led_red", "257"),
            ("led_green", "258"),
            ("key_ip", "234"),
            ("key_reset", "233"),
            ("watchdog_feed", "256"),
            ("io_power_en", "-1"),
        ),
        raw_gpio_board3=(
            ("board_plug0", "260"),
            ("board_plug1", "261"),
            ("board_plug2", "262"),
            ("board_plug3", "-1"),
            ("board_reset0", "201"),
            ("board_reset1", "202"),
            ("board_reset2", "203"),
            ("board_reset3", "-1"),
            ("board_reset_detect0", "193"),
            ("board_reset_detect1", "194"),
            ("board_reset_detect2", "195"),
            ("board_reset_detect3", "-1"),
        ),
        raw_gpio_board4=(
            ("board_plug0", "261"),
            ("board_plug1", "260"),
            ("board_plug2", "262"),
            ("board_plug3", "256"),
            ("board_reset0", "202"),
            ("board_reset1", "201"),
            ("board_reset2", "203"),
            ("board_reset3", "200"),
            ("board_reset_detect0", "194"),
            ("board_reset_detect1", "193"),
            ("board_reset_detect2", "195"),
            ("board_reset_detect3", "192"),
        ),
    ),
)


H616_INIT_SEQUENCES = (
    InitSequenceObservation(
        inner_path="etc/init.d/detect-btminer-config",
        ordered_shell_observations=(
            "platform_common_init",
            "source /usr/bin/miner-config-init.sh",
            "exit 1 when miner_type == unknown",
            "disable_serial_console_for_4boards",
            "/usr/bin/detect-eeprom-data",
            "source /usr/bin/detect-platform.sh",
            "platform_board_init",
        ),
    ),
)


M56S_VK40_BAUD_CONFLICT = EvidenceConflict(
    field_name="baud_rate",
    exact_identity="M56S++VK40",
    primary_path=("32_data.fex::etc/config/btminer.default.m56s++.vk40"),
    primary_artifact_sha256=H616_DATA_ARTIFACT.sha256,
    primary_value="12000000",
    secondary_path="projects/dcentos-whatsminer/docs/model_specs.csv",
    secondary_artifact_sha256=("14e9bd04d00f87185c16257c1bdcd64fcdd227d1392d966807a52c6a79eeb22f"),
    secondary_line=10,
    secondary_value="6000000",
    resolution=(
        "retain both versioned observations; require exact source identity; "
        "do not select a runtime baud"
    ),
)


MICROBT_KF_PROFILE_EVIDENCE = MicrobtKfProfileEvidence(
    artifact=H616_DATA_ARTIFACT,
    census=H616_DATA_CENSUS,
    psu_profile_paths=PSU_PROFILE_PATHS,
    platform_profile_paths=PLATFORM_PROFILE_PATHS,
    selected_kf1978_profiles=SELECTED_KF1978_PROFILES,
    selected_power_curves=SELECTED_POWER_CURVES,
    selected_psu_profiles=SELECTED_PSU_PROFILES,
    selected_platform_profiles=SELECTED_PLATFORM_PROFILES,
    init_sequences=H616_INIT_SEQUENCES,
    conflicts=(M56S_VK40_BAUD_CONFLICT,),
    protocol_boundary=ProtocolEvidenceBoundary(
        chip_id="0x1978",
        observed_profile_baud_rates=(6_000_000, 12_000_000),
    ),
)


def observations_for_exact_miner_type(
    miner_type: str,
) -> tuple[KfMinerProfileObservation, ...]:
    """Return exact observations without aliases, normalization, or fallback."""

    if type(miner_type) is not str:
        return ()
    return tuple(
        observation
        for observation in MICROBT_KF_PROFILE_EVIDENCE.selected_kf1978_profiles
        if observation.miner_type == miner_type
    )


__all__ = [
    "ArtifactEvidence",
    "EvidenceAuthority",
    "EvidenceConflict",
    "H616_DATA_ARTIFACT",
    "H616_DATA_CENSUS",
    "H616_INIT_SEQUENCES",
    "KfMinerProfileObservation",
    "M56S_VK40_BAUD_CONFLICT",
    "MICROBT_KF_PROFILE_EVIDENCE",
    "MicrobtKfProfileEvidence",
    "PLATFORM_PROFILE_PATHS",
    "PSU_PROFILE_PATHS",
    "PlatformProfileObservation",
    "ProfileCensus",
    "ProtocolEvidenceBoundary",
    "PsuProfileObservation",
    "RawPowerCurveObservation",
    "SELECTED_KF1978_PROFILES",
    "SELECTED_PLATFORM_PROFILES",
    "SELECTED_POWER_CURVES",
    "SELECTED_PSU_PROFILES",
    "observations_for_exact_miner_type",
]
