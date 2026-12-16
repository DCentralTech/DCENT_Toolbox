"""The general historical author stays fixed; only bound carrier intent moves."""
import pytest

from dcent_toolbox.core.s9_carrier_recovery import bind_final_environment
from dcent_toolbox.core.uboot_env import (
    build_install_env, build_uboot_env, parse_uboot_env, S9_FIRST_INSTALL_RECOVERY,
    S9_PARTITION_RECOVERY, S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
    S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
)


def fresh():
    return build_install_env(1, mac="02:00:00:00:00:01",
        recovery_fit_size=S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
        recovery_fit_sha256=S9_FIRST_INSTALL_RECOVERY_FIT_SHA256)


def test_only_named_pointer_changes_and_no_premature_location_marker():
    raw = fresh()
    values, header = parse_uboot_env(raw)
    values["operator_unknown"] = "retain exactly = calibration"
    raw = build_uboot_env(values, header_size=header, flags_byte=b"\xfe")
    final = bind_final_environment(raw)
    observed, final_header = parse_uboot_env(final)
    assert observed == dict(values, dcent_s9_first_install_recovery=S9_PARTITION_RECOVERY)
    assert final_header == 5 and final[4] == 254
    assert "dcent_s9_recovery_location" not in observed
    assert parse_uboot_env(fresh())[0]["dcent_s9_first_install_recovery"] == S9_FIRST_INSTALL_RECOVERY


@pytest.mark.parametrize("change", [
    {"firmware": "2"}, {"bootcmd": "run foreign"},
    {"dcent_s9_first_install_recovery": S9_PARTITION_RECOVERY},
    {"dcent_s9_recovery_fit_expected_sha256": "0" * 64},
    {"dcent_s9_recovery_location": "recovery-v1"},
])
def test_foreign_or_already_committed_environment_cannot_author_carrier_retry(change):
    values, header = parse_uboot_env(fresh())
    values.update(change)
    with pytest.raises(ValueError):
        bind_final_environment(build_uboot_env(values, header_size=header))


def test_four_byte_env_is_not_the_held_redundant_carrier_abi():
    values, _ = parse_uboot_env(fresh())
    with pytest.raises(ValueError):
        bind_final_environment(build_uboot_env(values, header_size=4))


def test_an_entire_raw_pair_is_not_a_single_final_environment_artifact():
    with pytest.raises(ValueError):
        bind_final_environment(fresh() + fresh())
