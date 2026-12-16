# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

import hashlib
import inspect
from dataclasses import FrozenInstanceError, asdict, fields
from pathlib import Path

import pytest

from dcent_toolbox.core import microbt_kf_profile_evidence as evidence


WORKSPACE_ROOT = Path(__file__).resolve().parents[3]


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _raw(options: tuple[tuple[str, str], ...]) -> dict[str, str]:
    return dict(options)


def test_exact_held_h616_data_artifact_receipt() -> None:
    assert asdict(evidence.H616_DATA_ARTIFACT) == {
        "path": (
            "research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/"
            "imagewty_unpacked/32_data.fex"
        ),
        "size": 8_388_608,
        "sha256": "829a2b192e9a57d43029f77d67dad602b8df2eb60483ad1830d35e5c02e538f4",
        "container_format": "ext4",
        "firmware_version": "20240124.11.Rel",
        "firmware_version_path": "etc/microbt_release",
    }

    artifact = WORKSPACE_ROOT / evidence.H616_DATA_ARTIFACT.path
    if not artifact.is_file():
        pytest.skip("held H616 data partition is not present in this checkout")
    assert artifact.stat().st_size == evidence.H616_DATA_ARTIFACT.size
    assert _sha256(artifact) == evidence.H616_DATA_ARTIFACT.sha256
    with artifact.open("rb") as stream:
        stream.seek(0x438)
        assert stream.read(2) == bytes.fromhex("53ef")


def test_exact_profile_census_and_distribution_totals() -> None:
    census = evidence.H616_DATA_CENSUS
    assert asdict(census) == {
        "btminer_profile_count": 229,
        "power_curve_profile_count": 229,
        "psu_profile_count": 35,
        "platform_profile_count": 23,
        "chip_id_counts": (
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
        "baud_rate_counts": ((6_000_000, 22), (9_000_000, 6), (12_000_000, 201)),
        "board_count_counts": ((3, 174), (4, 55)),
    }
    assert sum(count for _, count in census.chip_id_counts) == 229
    assert sum(count for _, count in census.baud_rate_counts) == 229
    assert sum(count for _, count in census.board_count_counts) == 229


def test_all_censused_psu_and_platform_names_are_pinned() -> None:
    assert len(evidence.PSU_PROFILE_PATHS) == 35
    assert len(set(evidence.PSU_PROFILE_PATHS)) == 35
    assert evidence.PSU_PROFILE_PATHS[0] == "etc/config/psu/DCDC-12-2200-E_0"
    assert evidence.PSU_PROFILE_PATHS[-1] == "etc/config/psu/P737B_0"
    assert "etc/config/psu/P463B_0" in evidence.PSU_PROFILE_PATHS
    assert "etc/config/psu/P467B_0" in evidence.PSU_PROFILE_PATHS

    assert len(evidence.PLATFORM_PROFILE_PATHS) == 23
    assert len(set(evidence.PLATFORM_PROFILE_PATHS)) == 23
    assert evidence.PLATFORM_PROFILE_PATHS[0] == "etc/config/platform/H3.CB2"
    assert evidence.PLATFORM_PROFILE_PATHS[-1] == "etc/config/platform/ZYNQ.V20"
    assert sum("/H616." in path for path in evidence.PLATFORM_PROFILE_PATHS) == 7
    assert sum("/H6OS." in path for path in evidence.PLATFORM_PROFILE_PATHS) == 12


def test_exact_kf1978_profile_rows() -> None:
    profiles = {profile.miner_type: profile for profile in evidence.SELECTED_KF1978_PROFILES}
    assert tuple(profiles) == (
        "M60SVK10",
        "M60VK10",
        "M56S++VK40",
        "M63SVK30",
        "M66SVK40",
    )
    assert {profile.chip_id for profile in profiles.values()} == {"0x1978"}

    assert _raw(profiles["M60SVK10"].raw_options) == {
        "baud_rate": "6000000",
        "detect_extend": "12000000",
        "board_num": "3",
        "chip_num": "215",
        "chip_column_num": "5",
        "cool_temp": "35",
        "fan_size_cm": "14",
    }
    assert _raw(profiles["M60VK10"].raw_options)["chip_num"] == "164"
    assert _raw(profiles["M60VK10"].raw_options)["chip_column_num"] == "4"

    m56 = _raw(profiles["M56S++VK40"].raw_options)
    assert (m56["baud_rate"], m56["board_num"], m56["chip_num"]) == (
        "12000000",
        "4",
        "132",
    )
    assert (m56["cool_mode"], m56["slot_link"]) == ("2", "0:1 2:3")
    assert (m56["temp_slot1_map"], m56["temp_slot3_map"]) == ("0", "2")
    assert (m56["eeprom_slot1_map"], m56["eeprom_slot3_map"]) == ("0", "2")

    m63 = _raw(profiles["M63SVK30"].raw_options)
    assert (m63["cool_mode"], m63["chip_num"], m63["chip_column_num"]) == (
        "3",
        "370",
        "5",
    )
    m66 = _raw(profiles["M66SVK40"].raw_options)
    assert (m66["cool_mode"], m66["chip_num"], m66["chip_column_num"]) == (
        "2",
        "240",
        "5",
    )


def test_lookup_is_exact_and_never_resolves_a_generic_model_alias() -> None:
    exact = evidence.observations_for_exact_miner_type("M60SVK10")
    assert len(exact) == 1
    assert exact[0].inner_path == "etc/config/btminer.default.m60s.vk10"
    assert evidence.observations_for_exact_miner_type("M60S") == ()
    assert evidence.observations_for_exact_miner_type("m60svk10") == ()
    assert evidence.observations_for_exact_miner_type("") == ()

    class MatchAnything:
        def __eq__(self, _other: object) -> bool:
            return True

    class StringSubclass(str):
        def __eq__(self, _other: object) -> bool:
            return True

    assert evidence.observations_for_exact_miner_type(MatchAnything()) == ()
    assert evidence.observations_for_exact_miner_type(StringSubclass("M60SVK10")) == ()


def test_power_curves_preserve_raw_six_token_rows_without_units() -> None:
    curves = {curve.inner_path: curve for curve in evidence.SELECTED_POWER_CURVES}
    m60s = curves["etc/config/powers.default.m60s.vk10"]
    assert _raw(m60s.raw_common) == {"version": "2", "board_temp_protect": "83"}
    assert m60s.option_section == "power_PXX1X"
    assert _raw(m60s.raw_section_options) == {"config": "config"}
    assert m60s.section == "config"
    assert _raw(m60s.raw_rows) == {
        "bin1v1_A": "61.4 1160 80 97 0000 18.7",
        "bin6v1_E": "61.4 1210 76 97 0000 18.7",
        "bin1": "61.4 1200 70 97 0000 18.7",
    }

    m63s = curves["etc/config/powers.default.m63s.vk30"]
    assert _raw(m63s.raw_common) == {
        "chip_temp_protect": "120",
        "board_temp_protect": "75",
        "board_temp_overheat": "80",
        "ft_chip_temp_warn": "95",
        "hp_ft_chip_temp_warn": "105",
        "version": "2",
    }
    assert m63s.option_section == "power_PXX4X"
    assert _raw(m63s.raw_section_options) == {
        "voltage_boot": "4500",
        "voltage_boot_high": "4700",
        "config": "config",
    }
    assert m63s.section == "config"
    assert _raw(m63s.raw_rows) == {
        "bin1": "91 4400 50 97 0000 18.7",
        "hp_bin1": "100 4600 50 97 9400 0.0",
        "lp_bin1": "80 4200 50 97 5000 0.0",
    }
    assert len(m63s.vendor_field_comment.split()) == 5
    assert all(len(row.split()) == 6 for _, row in m63s.raw_rows)
    assert m60s.field_semantics_complete is False
    assert m63s.field_semantics_complete is False
    assert m60s.units_complete is False
    assert m63s.units_complete is False


def test_selected_psu_envelopes_are_literal_observations_only() -> None:
    psus = {profile.name: _raw(profile.raw_common) for profile in evidence.SELECTED_PSU_PROFILES}
    assert tuple(psus) == ("P221B", "P222B", "P463B", "P467B")
    assert (psus["P221B"]["voltage_min"], psus["P221B"]["voltage_max"]) == (
        "1050",
        "1450",
    )
    assert (psus["P222B"]["voltage_min"], psus["P222B"]["voltage_max"]) == (
        "1150",
        "1550",
    )
    assert psus["P222B"] == {
        "has_pin": "1",
        "has_iin": "1",
        "has_iout": "1",
        "voltage_min": "1150",
        "voltage_limit": "1500",
        "voltage_max": "1550",
        "voltage_step": "1",
        "voltage_boot": "1350",
        "voltage_boot_high": "1450",
        "power_limit": "3600",
        "power_max": "3800",
        "iout_limit": "295.0",
        "iout_max": "305.0",
        "iin_limit": "16.8",
        "iin_max": "17.6",
        "efficiency": "0.96",
    }
    assert (
        psus["P463B"]["phases"],
        psus["P463B"]["voltage_boot"],
        psus["P463B"]["power_max"],
    ) == ("3", "2600", "8400")
    assert (
        psus["P467B"]["phases"],
        psus["P467B"]["voltage_boot"],
        psus["P467B"]["power_max"],
    ) == ("3", "2800", "8400")
    for name in ("P463B", "P467B"):
        assert psus[name]["has_pin"] == "1"
        assert psus[name]["has_iin"] == "1"
        assert psus[name]["has_iout"] == "1"
        assert psus[name]["iout_limit"] == "305.0"
        assert psus[name]["iout_max"] == "320.0"
        assert psus[name]["iin_limit"] == "16"
        assert psus[name]["iin_max"] == "16.8"
        assert psus[name]["efficiency"] == "0.96"


def test_h616_cb6_v10_gpio_and_init_order_are_exact() -> None:
    platform = evidence.SELECTED_PLATFORM_PROFILES[0]
    assert platform.inner_path == "etc/config/platform/H616.CB6.V10"
    assert _raw(platform.raw_common) == {
        "platform": "H616",
        "name": "CB6",
        "version": "10",
        "has_env_temp": "1",
        "has_env_humidity": "0",
    }
    assert _raw(platform.raw_gpio) == {
        "led_red": "257",
        "led_green": "258",
        "key_ip": "234",
        "key_reset": "233",
        "watchdog_feed": "256",
        "io_power_en": "-1",
    }
    assert _raw(platform.raw_gpio_board3)["board_reset_detect3"] == "-1"
    assert _raw(platform.raw_gpio_board4)["board_reset_detect3"] == "192"

    init = evidence.H616_INIT_SEQUENCES[0]
    assert init.inner_path == "etc/init.d/detect-btminer-config"
    assert init.ordered_shell_observations == (
        "platform_common_init",
        "source /usr/bin/miner-config-init.sh",
        "exit 1 when miner_type == unknown",
        "disable_serial_console_for_4boards",
        "/usr/bin/detect-eeprom-data",
        "source /usr/bin/detect-platform.sh",
        "platform_board_init",
    )
    assert init.exact_called_function_bodies_recovered is False


def test_versioned_baud_conflict_is_retained_and_not_resolved() -> None:
    conflict = evidence.M56S_VK40_BAUD_CONFLICT
    assert asdict(conflict) == {
        "field_name": "baud_rate",
        "exact_identity": "M56S++VK40",
        "primary_path": "32_data.fex::etc/config/btminer.default.m56s++.vk40",
        "primary_artifact_sha256": evidence.H616_DATA_ARTIFACT.sha256,
        "primary_value": "12000000",
        "secondary_path": "projects/dcentos-whatsminer/docs/model_specs.csv",
        "secondary_artifact_sha256": (
            "14e9bd04d00f87185c16257c1bdcd64fcdd227d1392d966807a52c6a79eeb22f"
        ),
        "secondary_line": 10,
        "secondary_value": "6000000",
        "resolution": (
            "retain both versioned observations; require exact source identity; "
            "do not select a runtime baud"
        ),
    }
    secondary = WORKSPACE_ROOT / conflict.secondary_path
    if secondary.is_file():
        assert _sha256(secondary) == conflict.secondary_artifact_sha256
        assert secondary.read_text(encoding="utf-8").splitlines()[9] == (
            "M56S++VK40,0x1978,6000000,4,132,3,,"
        )


def test_kf1978_protocol_transfer_and_all_authority_stay_unresolved_or_false() -> None:
    boundary = evidence.MICROBT_KF_PROFILE_EVIDENCE.protocol_boundary
    assert boundary.chip_id == "0x1978"
    assert boundary.observed_profile_baud_rates == (6_000_000, 12_000_000)
    assert boundary.kf1950_wire_contract_is_transferable is None
    assert boundary.uart_frame_verified_for_chip is False
    assert boundary.crc_verified_for_chip is False
    assert boundary.init_sequence_verified_for_chip is False
    assert boundary.nonce_path_verified_for_chip is False

    authority = evidence.MICROBT_KF_PROFILE_EVIDENCE.authority
    assert all(getattr(authority, item.name) is False for item in fields(authority))
    with pytest.raises(FrozenInstanceError):
        authority.uart_transmit_authorized = True  # type: ignore[misc]


def test_module_has_no_runtime_io_or_executor_integration() -> None:
    source = inspect.getsource(evidence)
    for forbidden in (
        "import os",
        "import socket",
        "import subprocess",
        "import requests",
        "from pathlib import Path",
        "open(",
        "/dev/tty",
        "/dev/i2c",
    ):
        assert forbidden not in source
