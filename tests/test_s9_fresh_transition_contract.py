"""Fresh transition emits the same partition contract that phase2 admits.

The actual kernel parser is a separate guest qualification; this executes
the authored bootargs construction and never substitutes a hand-written map
for proof of what the producer emits.
"""
from __future__ import annotations

import os
import shlex
import subprocess

import pytest

from dcent_toolbox.core import uboot_env as u
from dcent_toolbox.core.nand_layout import S9_BRAIINS_EXPECTED_PARTITIONS
from dcent_toolbox.core.stock_installer import validate_s9_braiins_partition_map, StockPartitionMapError


def emitted_environment():
    raw = u.build_stock_transition_env("00:11:22:33:44:55", bitstream_size=164570,
                                      kernel_size=u.S9_FIRST_INSTALL_RECOVERY_FIT_SIZE)
    values, header = u.parse_uboot_env(raw)
    assert header == 5 and raw[4] == 1
    return values


def execute_bootargs(script, environment):
    result = subprocess.run(["sh", "-c", '''set -eu
setenv() { name=$1; shift; export "$name=$*"; }
eval "$AUTHORED_SCRIPT"
printf '%s\\n' "$bootargs"
'''], env=os.environ | environment | {"AUTHORED_SCRIPT": script},
        capture_output=True, text=True, check=True)
    return result.stdout.strip()


def test_fresh_transition_executes_exact_ten_partition_ram_bootargs():
    env = emitted_environment()
    bootargs = execute_bootargs(env["set_bootargs"], env)
    tokens = shlex.split(bootargs)
    assert tokens.count(u.BRAIINS_MTDPARTS) == 1
    assert "256m@0x0(nand)" not in bootargs
    assert len(next(token for token in tokens if token.startswith("mtdparts=")).split(":", 1)[1].split(",")) == 10
    assert tokens.count("root=/dev/ram0") == 1
    assert tokens.count("panic=5") == 1
    assert "noinitrd" not in tokens
    assert not any(token.startswith("ubi.mtd=") for token in tokens)


def test_unused_vendor_stage2_is_not_advertised_to_carrier_service():
    env = emitted_environment()
    assert not ({"stage2_off", "stage2_size", "stage2_mtd"} & env.keys())
    # The exact carrier bos_upgrade.sh uses set -e and its first fw_printenv
    # assignment. Missing metadata must stop it before any device access.
    result = subprocess.run(["sh", "-c", '''set -e
fw_printenv() { return 1; }
FIRMWARE_OFFSET=$(fw_printenv -n stage2_off 2>/dev/null)
printf 'DEVICE_ACCESS_REACHED\\n'
'''], capture_output=True, text=True)
    assert result.returncode != 0
    assert "DEVICE_ACCESS_REACHED" not in result.stdout


@pytest.mark.parametrize("vendor_request", [{"stage2_off": 0xBA00000}, {"stage2_size": 0x1A14667}])
def test_explicit_vendor_stage2_request_cannot_silently_enter_first_party_route(vendor_request):
    with pytest.raises(ValueError, match="vendor stage2"):
        u.build_stock_transition_env("00:11:22:33:44:55", **vendor_request)


def test_historical_alias_constants_and_strict_geometry_admission_are_preserved():
    assert ",256m@0x0(nand)" in u._BRAIINS_BOOTARGS
    assert ",256m@0x0(nand)" in u._TRANSITION_BOOTARGS
    assert ",256m@0x0(nand)" in u.LEGACY_TRANSITION_SET_BOOTARGS
    rows = "dev: size erasesize name\n" + "\n".join(
        f'mtd{i}: {size:08x} 00020000 "{name}"'
        for i, (name, size) in enumerate(S9_BRAIINS_EXPECTED_PARTITIONS)) + "\n"
    validate_s9_braiins_partition_map(rows)
    with pytest.raises(StockPartitionMapError):
        validate_s9_braiins_partition_map(rows + 'mtd10: 10000000 00020000 "nand"\n')
