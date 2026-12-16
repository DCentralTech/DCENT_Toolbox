"""Source authority beyond an exact map, before workspace or mutation."""
import asyncio

import pytest

from dcent_toolbox.core.stock_installer import read_carrier_source
from dcent_toolbox.core.uboot_env import build_stock_transition_env, parse_uboot_env, _TRANSITION_BOOTARGS


class Source:
    def __init__(self, values=None, rc=0, raw=None):
        self.values = values or parse_uboot_env(build_stock_transition_env("02:00:00:00:00:01"))[0]
        self.rc, self.raw, self.commands = rc, raw, []

    async def exec_command(self, command, timeout):
        self.commands.append(command)
        assert "fw_printenv -c /proc/self/fd/3" in command
        assert "mkdir" not in command and "nandwrite" not in command and "ubiformat" not in command
        return self.rc, (self.raw if self.raw is not None else
                         "".join(f"{key}={value}\n" for key,value in sorted(self.values.items())))


def test_exact_source_keeps_unknown_key_and_uses_one_readonly_observation():
    session = Source()
    session.values["operator_unknown"] = "retain = factory calibration"
    observed = asyncio.run(read_carrier_source(session))
    assert observed["operator_unknown"] == "retain = factory calibration"
    assert len(session.commands) == 1


@pytest.mark.parametrize("value", ["value ", "value\t", "a \tb", "\vvalue", "\fvalue",
                                  "before\x85shadow=carry", "before\u2028shadow=carry"])
def test_representable_whitespace_and_unicode_values_are_retained_without_split_or_trim(value):
    session = Source()
    session.values["operator_unknown"] = value
    observed = asyncio.run(read_carrier_source(session))
    assert observed["operator_unknown"] == value
    assert "shadow" not in observed


@pytest.mark.parametrize("value", ["", " value", "\tvalue", "R" * 1006])
def test_unknown_value_not_representable_in_complete_rollback_refuses_before_mutation(value):
    session = Source()
    session.values["operator_unknown"] = value
    with pytest.raises(ValueError):
        asyncio.run(read_carrier_source(session))


@pytest.mark.parametrize("change", [
    {"bootcmd": "run unqualified_boot"},
    {"set_bootargs": "setenv bootargs " + _TRANSITION_BOOTARGS},
    {"kernel_size": "0x1234"},
    {"bitstream_size": "0x1234"},
    {"stage2_off": "0xba00000"},
    {"stage2_mtd": "10"},
    {"dcent_s9_recovery_location": "recovery-v1"},
    {"miner_model": "Antminer S9j"},
    {"ethaddr": "ambiguous-device"},
])
def test_foreign_dispatch_fit_fabric_or_armed_vendor_metadata_refuses(change):
    session = Source()
    session.values.update(change)
    with pytest.raises(ValueError):
        asyncio.run(read_carrier_source(session))


@pytest.mark.parametrize("raw", [
    "Warning: Bad CRC, using default environment\nfirmware=1\n",
    "firmware=1\nfirmware=1\n", "badkey\n", "key=\n",
])
def test_warning_default_duplicate_or_incomplete_snapshot_has_no_source_authority(raw):
    with pytest.raises(ValueError):
        asyncio.run(read_carrier_source(Source(raw=raw)))


def test_active_root_topology_or_reader_refusal_never_falls_back_to_map_authority():
    with pytest.raises(ValueError, match="probe refused"):
        asyncio.run(read_carrier_source(Source(rc=1, raw="not a RAM carrier")))


def test_raw_carriage_return_cannot_become_an_additional_projected_key():
    values = Source().values
    raw = "".join(f"{key}={value}\n" for key,value in sorted(values.items()))
    raw += "operator_unknown=before\rshadow=carry\n"
    with pytest.raises(ValueError, match="ambiguously decoded"):
        asyncio.run(read_carrier_source(Source(raw=raw)))
