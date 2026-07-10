"""Tests for `dcent asic` parent — init-gen / i2c-scan / fpga-regs / pic-analyze.

Verifies:
- subcommand `--help` works (engine modules importable end-to-end)
- `init-gen` engine generates a sequence and JSON output round-trips
- i2cdetect output parser handles canonical Bitmain matrices
- `i2c-scan` SSH orchestration wires through a mock ssh invoker
- `fpga-regs` devmem parser + register decode flow with mock SSH
- `pic-analyze` log scraper picks PIC mentions + cross-walks to model
- target-contacting paths never issue a write command (READ-only contract)
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from dcent_toolbox.core.asic import (
    fpga_regs,
    i2c_scan,
    init_gen,
    pic_analyze,
)


# ---------------------------------------------------------------------------
# CLI smoke — make sure the asic parent registers + helps
# ---------------------------------------------------------------------------


def _run_module(*argv: str) -> subprocess.CompletedProcess:
    src_dir = Path(__file__).resolve().parent.parent / "src"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(src_dir) + os.pathsep + env.get("PYTHONPATH", "")
    env["DCENT_NO_BANNER"] = "1"
    env["DCENT_FAST_BOOT"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "dcent_toolbox", *argv],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


def test_asic_help_returns_zero():
    result = _run_module("asic", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "init-gen" in combined
    assert "i2c-scan" in combined
    assert "fpga-regs" in combined
    assert "pic-analyze" in combined


def test_asic_init_gen_help_returns_zero():
    result = _run_module("asic", "init-gen", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--chips" in combined
    assert "--freq" in combined


# ---------------------------------------------------------------------------
# Unified output-format contract (CLI-1 / PB-10)
# ---------------------------------------------------------------------------


def test_asic_init_gen_json_yields_parseable_json():
    result = _run_module("asic", "init-gen", "bm1366", "--json")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["chip"] == "bm1366"
    assert "sequence_hex" in payload


def test_asic_init_gen_python_store_const_alias():
    """``--python`` is a store_const alias into output_format, not a
    divergent local enum."""
    result = _run_module("asic", "init-gen", "bm1366", "--python")
    assert result.returncode == 0, result.stderr
    assert "[" in result.stdout and "]" in result.stdout


def test_asic_init_gen_csv_is_documented_error_not_silent_table():
    """csv is meaningless for an init byte-sequence — it must error to
    stderr with a nonzero exit, never silently fall back to a table."""
    result = _run_module("asic", "init-gen", "bm1366", "--csv")
    assert result.returncode != 0
    assert "csv" in (result.stdout + result.stderr).lower()


def test_asic_subcommands_no_local_output_enum():
    """The old divergent ``--output`` enum must be gone from every asic
    subcommand (PB-10: it silently swallowed the global --csv). We assert
    on the registered optional flags, not help prose."""
    import argparse as _argparse
    from dcent_toolbox.cli.commands import asic as asic_cmd

    parser = _argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    asic_cmd.register(sub)
    asic_parser = sub.choices["asic"]
    asic_sub_action = next(
        a for a in asic_parser._actions
        if isinstance(a, _argparse._SubParsersAction)
    )
    for name in ("init-gen", "i2c-scan", "fpga-regs", "pic-analyze"):
        leaf = asic_sub_action.choices[name]
        opts = set()
        for action in leaf._actions:
            opts.update(action.option_strings)
        assert "--output" not in opts, (
            f"asic {name} still exposes the divergent --output enum"
        )
        assert "--format" in opts, f"asic {name} missing unified --format"


def test_asic_i2c_scan_help_returns_zero():
    result = _run_module("asic", "i2c-scan", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--bus" in combined
    assert "--user" in combined


def test_asic_fpga_regs_help_returns_zero():
    result = _run_module("asic", "fpga-regs", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--axi-base" in combined
    assert "--offset" in combined


def test_asic_pic_analyze_help_returns_zero():
    result = _run_module("asic", "pic-analyze", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--model" in combined
    assert "--lines" in combined


# ---------------------------------------------------------------------------
# init-gen engine
# ---------------------------------------------------------------------------


def test_init_gen_default_chips_bm1366():
    result = init_gen.generate(chip="bm1366")
    assert result.chip == "bm1366"
    assert result.num_chips == init_gen.CHIP_CONFIGS["bm1366"]["default_chips"]
    assert result.output_format == "hex"
    assert isinstance(result.formatted, str) and result.formatted.strip()


def test_init_gen_overrides_apply():
    result = init_gen.generate(
        chip="bm1366",
        num_chips=8,
        freq_mhz=400,
        voltage=0.4,
        baud=115200,
        ticket_mask=0xff,
        enable_version_rolling=False,
        output="annotated",
    )
    assert result.num_chips == 8
    assert result.target_freq_mhz == 400.0
    assert result.target_voltage == pytest.approx(0.4)
    assert result.output_format == "annotated"
    assert "bm1366" in result.formatted.lower() or "BM1366" in result.formatted


def test_init_gen_python_output():
    result = init_gen.generate(chip="bm1366", num_chips=4, output="python")
    assert result.output_format == "python"
    # `format_python` emits a python literal — should at least contain a list
    assert "[" in result.formatted and "]" in result.formatted


def test_init_gen_rejects_bad_chip_count():
    with pytest.raises(ValueError):
        init_gen.generate(chip="bm1366", num_chips=0)
    with pytest.raises(ValueError):
        init_gen.generate(chip="bm1366", num_chips=200)


def test_init_gen_rejects_unknown_output_format():
    with pytest.raises(ValueError):
        init_gen.generate(chip="bm1366", output="xml")


def test_init_gen_pll_info_populated():
    result = init_gen.generate(chip="bm1366", num_chips=2)
    assert result.pll_info is not None
    assert "actual_freq_mhz" in result.pll_info or "fbdiv" in result.pll_info


# ---------------------------------------------------------------------------
# i2c-scan engine
# ---------------------------------------------------------------------------


_I2CDETECT_FIXTURE = """     0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f
00:          -- -- -- -- -- -- -- -- -- -- -- -- --
10: 10 -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
20: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
30: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
40: -- -- -- -- -- -- -- -- 48 49 4a -- 4c 4d 4e --
50: -- -- -- -- -- 55 56 57 -- -- -- -- -- -- -- --
60: -- -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
70: -- -- -- -- -- -- -- --
"""


def test_parse_i2cdetect_canonical_s9_matrix():
    addrs = i2c_scan.parse_i2cdetect_output(_I2CDETECT_FIXTURE)
    assert addrs == [0x10, 0x48, 0x49, 0x4A, 0x4C, 0x4D, 0x4E, 0x55, 0x56, 0x57]


def test_parse_i2cdetect_treats_uu_as_present():
    text = "00: -- -- -- -- -- -- -- -- -- UU -- -- -- -- -- --\n"
    addrs = i2c_scan.parse_i2cdetect_output(text)
    assert 0x09 in addrs


def test_identify_device_known_addresses():
    assert i2c_scan.identify_device(0x55)[0] == i2c_scan.DEV_PIC_S9
    assert i2c_scan.identify_device(0x60)[0] == i2c_scan.DEV_PIC_S19
    assert i2c_scan.identify_device(0x4C)[0] == i2c_scan.DEV_TMP75
    assert i2c_scan.identify_device(0x10)[0] == i2c_scan.DEV_PSU_APW12
    assert i2c_scan.identify_device(0xFF)[0] == i2c_scan.DEV_UNKNOWN


def test_scan_target_read_only_commands_via_mock_ssh():
    """The scanner only issues `i2cdetect -y N` (and a `command -v` probe).

    No `i2cset`, no `i2cdump -y -r`, no writes — verify the exact commands.
    """
    issued: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        issued.append(cmd)
        if "command -v i2cdetect" in cmd:
            return "/usr/sbin/i2cdetect\n"
        if "i2cdetect -y 0" in cmd:
            return _I2CDETECT_FIXTURE
        # other buses report missing
        return "Error: Could not open file `/dev/i2c-1': No such file"

    result = asyncio.run(
        i2c_scan.scan_target(
            "1.2.3.4",
            user="root",
            password="",
            buses=[0, 1],
            ssh=fake_ssh,
        )
    )

    # Every command must be read-only — i2cdetect / command -v only.
    for cmd in issued:
        assert "i2cset" not in cmd
        assert "i2cdump" not in cmd
        assert "echo" not in cmd or "i2c" not in cmd  # no write tricks
        # i2cdetect probes addresses harmlessly. The lib uses -y (no prompt)
        assert ("i2cdetect" in cmd) or ("command -v" in cmd)

    assert result.target == "1.2.3.4"
    assert result.raw_detect_path_check == "/usr/sbin/i2cdetect"
    assert result.buses[0].error is None
    assert 0x55 in result.buses[0].addresses
    assert result.buses[1].error is not None
    assert 0 in result.buses_present
    assert 1 not in result.buses_present


def test_scan_target_handles_ssh_failure():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return None

    result = asyncio.run(
        i2c_scan.scan_target("1.2.3.4", buses=[0], ssh=fake_ssh)
    )
    assert result.buses[0].error == "ssh command failed"


def test_scan_result_as_dict_shape():
    async def fake_ssh(ip, user, password, cmd, timeout):
        if "i2cdetect" in cmd:
            return _I2CDETECT_FIXTURE
        return "/usr/sbin/i2cdetect\n"

    result = asyncio.run(
        i2c_scan.scan_target("1.2.3.4", buses=[0], ssh=fake_ssh)
    )
    d = result.as_dict()
    assert d["target"] == "1.2.3.4"
    assert "buses" in d and "0" in d["buses"]
    assert any("0x55" in a for a in d["buses"]["0"]["addresses"])


# ---------------------------------------------------------------------------
# fpga-regs engine
# ---------------------------------------------------------------------------


def test_parse_devmem_output_busybox():
    assert fpga_regs.parse_devmem_output("0xC501\n") == 0xC501
    assert fpga_regs.parse_devmem_output("Value at address 0x43C00000 (...): 0xDEADBEEF\n") == 0xDEADBEEF
    assert fpga_regs.parse_devmem_output("not hex here") is None


def test_get_register_map_contains_canonical_offsets():
    reg_map = fpga_regs.get_register_map()
    assert 0x000 in reg_map
    assert reg_map[0x000]["name"] == "HARDWARE_VERSION"
    assert 0x008 in reg_map  # HASH_ON_PLUG
    assert 0x010 in reg_map  # RETURN_NONCE


def test_decode_register_hw_version():
    decoded = fpga_regs.decode_register(0x000, 0xC501)
    assert decoded["name"] == "HARDWARE_VERSION"
    assert decoded["value"] == 0xC501
    assert decoded["value_hex"] == "0x0000C501"


def test_decode_register_unknown_offset():
    decoded = fpga_regs.decode_register(0xFFF, 0x12345678)
    assert decoded["name"].startswith("REG_")
    assert decoded["value"] == 0x12345678


def test_read_registers_uses_devmem_only_no_writes():
    issued: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        issued.append(cmd)
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        if "devmem" in cmd:
            # Return a non-zero value so decoded fields populate
            return "0xC501\n"
        return ""

    result = asyncio.run(
        fpga_regs.read_registers(
            "1.2.3.4",
            user="root",
            password="",
            offsets=[0x000, 0x008],
            ssh=fake_ssh,
        )
    )

    # All issued commands must be reads — `devmem 0xADDR 32` (read-only when
    # the third "value to write" arg is omitted) or a `command -v` probe.
    SHELL_SUGAR = {"2>&1", "||", "true", "&&", "false", "2>/dev/null"}
    for cmd in issued:
        assert "devmem" in cmd or "command -v" in cmd
        # devmem write form would be `devmem ADDR 32 VALUE`; we use `32`
        # only (read form).
        if "devmem" in cmd and "command -v" not in cmd:
            tokens = cmd.split()
            dev_idx = next(
                (i for i, t in enumerate(tokens) if t.endswith("devmem")), -1
            )
            if dev_idx >= 0:
                # tokens after `devmem` are: ADDR, 32, [VALUE]
                after = tokens[dev_idx + 1 :]
                meaningful = [
                    t for t in after
                    if t and t not in SHELL_SUGAR and not t.startswith("2>")
                ]
                # read form has exactly 2 meaningful tokens: ADDR, 32
                assert len(meaningful) <= 2, f"devmem write detected: {cmd!r}"

    assert len(result.registers) == 2
    assert result.registers[0].value == 0xC501
    assert result.registers[0].error is None
    assert result.registers[0].decoded is not None


def test_read_registers_handles_missing_devmem():
    async def fake_ssh(ip, user, password, cmd, timeout):
        if "command -v devmem" in cmd:
            return "MISSING\n"
        return ""

    result = asyncio.run(
        fpga_regs.read_registers(
            "1.2.3.4", offsets=[0x000], ssh=fake_ssh
        )
    )
    assert any("devmem not found" in n for n in result.notes)


def test_read_registers_default_offsets_includes_all():
    async def fake_ssh(ip, user, password, cmd, timeout):
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        return "0x00000000\n"

    result = asyncio.run(
        fpga_regs.read_registers(
            "1.2.3.4", ssh=fake_ssh
        )
    )
    expected = sorted(fpga_regs.get_register_map().keys())
    assert result.offsets_scanned == expected


# ---------------------------------------------------------------------------
# pic-analyze engine
# ---------------------------------------------------------------------------


def test_list_models_includes_canonical_set():
    models = pic_analyze.list_models()
    assert "S9" in models
    assert "S19" in models
    assert "S19jPro" in models
    assert "S21" in models


def test_get_model_map_s9():
    m = pic_analyze.get_model_map("S9")
    assert m["model"].startswith("Antminer S9")
    assert m["has_pic"] is True
    assert m["pic_base_addr"] == 0x50
    slots = {b["slot"] for b in m["boards"]}
    assert slots == {0, 1, 2}


def test_get_model_map_unknown_raises():
    with pytest.raises(KeyError):
        pic_analyze.get_model_map("nope")


def test_analyze_target_scrapes_dmesg_and_cross_walks():
    sample_dmesg = (
        "[   12.345] bm1387: pic_addr=0x55 voltage=0xff\n"
        "[   13.000] bmminer i2c write to 0x4C reg 0x00\n"
        "[   14.000] some unrelated kernel line\n"
        "[   15.000] iic_command 0x48 -> set_voltage 0xa0\n"
    )

    async def fake_ssh(ip, user, password, cmd, timeout):
        if "dmesg" in cmd:
            return sample_dmesg
        if "__DCENT_NOT_FOUND__" in cmd:
            return "__DCENT_NOT_FOUND__:/var/log/messages\n"
        # all log files absent
        return "__DCENT_NOT_FOUND__:absent\n"

    result = asyncio.run(
        pic_analyze.analyze_target(
            "1.2.3.4",
            user="root",
            password="",
            model="S9",
            ssh=fake_ssh,
        )
    )

    assert result.model == "S9"
    assert result.model_map is not None
    # dmesg should be present in sources
    dmesg_src = next((s for s in result.sources if s.source == "dmesg"), None)
    assert dmesg_src is not None
    assert 0x55 in dmesg_src.addresses_seen
    assert 0x4C in dmesg_src.addresses_seen
    # cross-walk recognises 0x55 → PIC slot 0 chain (S9 model)
    slots = result.cross_walk.get("slots", {})
    assert "0" in slots  # slot 0 hits via PIC 0x50? Wait S9 board map is
    # b.pic_addr=0x50, but address 0x55 isn't in the S9 board map directly.
    # The S9 model uses 0x50/0x51/0x52 in its boards list, not 0x55.
    # Confirm cross-walk works against the *map* (slot 0 pic = 0x50).
    # So 0x55 will land in unknown_addresses. Validate that.
    unknown = result.cross_walk.get("unknown_addresses", [])
    assert "0x55" in unknown
    # 0x4C is slot 0 temp_sensor_1 in S9 map → should match
    assert "0" in slots
    assert any(h["addr_hex"] == "0x4C" for h in slots["0"])


def test_analyze_target_read_only_commands():
    issued: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        issued.append(cmd)
        return ""

    asyncio.run(
        pic_analyze.analyze_target(
            "1.2.3.4",
            user="root",
            password="",
            model="S9",
            ssh=fake_ssh,
        )
    )

    # All issued must be `dmesg | tail` or `test -r ... && tail` shape.
    # No `dd`, no `echo > /dev/i2c`, no `i2cset`.
    # NOTE: `2>/dev/null` (stderr discard) is fine; we only forbid stdout
    # redirection to /dev/* devices.
    for cmd in issued:
        assert "i2cset" not in cmd
        # Forbid writes to /dev/* (stdout/data redirect). Allow `2>/dev/null`.
        sanitized = cmd.replace("2>/dev/null", "").replace("2> /dev/null", "")
        assert ">/dev/" not in sanitized and "> /dev/" not in sanitized
        assert " dd " not in f" {cmd} "
        assert any(tok in cmd for tok in ("dmesg", "tail", "test -r"))


def test_analyze_target_handles_unknown_model():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return ""

    result = asyncio.run(
        pic_analyze.analyze_target(
            "1.2.3.4", model="MysteryS25", ssh=fake_ssh
        )
    )
    assert result.model_map is None
    # the unknown model should surface as a note (KeyError caught upstream)
    assert any("unknown model" in n for n in result.notes)


def test_analyze_target_without_model_emits_hint():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return ""

    result = asyncio.run(
        pic_analyze.analyze_target("1.2.3.4", ssh=fake_ssh)
    )
    assert result.model_map is None
    assert any("no model specified" in n for n in result.notes)


def test_analyze_result_as_dict_shape():
    async def fake_ssh(ip, user, password, cmd, timeout):
        if "dmesg" in cmd:
            return "i2c write to 0x55\n"
        return ""

    result = asyncio.run(
        pic_analyze.analyze_target("1.2.3.4", model="S9", ssh=fake_ssh)
    )
    d = result.as_dict()
    assert d["target"] == "1.2.3.4"
    assert d["model"] == "S9"
    assert isinstance(d["sources"], list)
    assert isinstance(d["cross_walk"], dict)


# ---------------------------------------------------------------------------
# Sanity: standalone tools/ files still exist (we didn't delete them)
# ---------------------------------------------------------------------------


def test_standalone_tools_preserved():
    """The bundled helper scripts the asic engines wrap must be present.

    They are vendored inside the package (`dcent_toolbox/_tools/`), so this passes
    in a standalone checkout / pip install too (resolve() also falls back to a
    repo-root tools/ dir in a dev monorepo).
    """
    from dcent_toolbox._tools import resolve

    for fname in (
        "init_sequence_generator.py",
        "fpga_register_scanner.py",
        "pic_protocol_analyzer.py",
    ):
        p = resolve(fname)
        assert p is not None and p.is_file(), f"missing bundled tool: {fname}"
