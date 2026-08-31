"""Tests for `dcent live` — devmem / probe-chain / fpga-regdump trio.

Verifies:
- subcommand `--help` works (engine modules importable end-to-end)
- `live devmem peek` decodes BusyBox `devmem` output
- `live devmem poke` REFUSES without --yes-i-know-what-im-doing
- `live devmem poke` REFUSES dangerous addresses even with the safety flag
- `live devmem poke` accepts safe addresses with the safety flag
- `live probe-chain` decodes a GetAddress response over a mock SSH
- `live fpga regdump` walks the per-bitstream base list
- The destructive-confirm CLI flag is the exact literal --yes-i-know-what-im-doing
- READ-only paths never issue write commands
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from dcent_toolbox.core.live import devmem, fpga_regdump, probe_chain


# ---------------------------------------------------------------------------
# CLI smoke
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


def test_live_help_returns_zero():
    result = _run_module("live", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "devmem" in combined
    assert "probe-chain" in combined
    assert "fpga" in combined


def test_live_devmem_help_returns_zero():
    result = _run_module("live", "devmem", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "peek" in combined
    assert "poke" in combined


def test_live_devmem_peek_help_returns_zero():
    result = _run_module("live", "devmem", "peek", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--width" in combined
    assert "address" in combined.lower()


def test_live_devmem_poke_help_mentions_safety_flag():
    """The destructive-confirm flag must appear in `poke --help`.

    The contract requires the EXACT long-form flag, no shorter alias.
    """
    result = _run_module("live", "devmem", "poke", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--yes-i-know-what-im-doing" in combined, (
        "poke --help must surface the exact long-form safety flag"
    )


def test_live_probe_chain_help_returns_zero():
    result = _run_module("live", "probe-chain", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--chain" in combined
    assert "--profile" in combined


def test_live_fpga_regdump_help_returns_zero():
    result = _run_module("live", "fpga", "regdump", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--bitstream" in combined


def test_live_devmem_poke_refuses_without_safety_flag():
    """End-to-end CLI check: omitting --yes-i-know-what-im-doing exits 2."""
    result = _run_module(
        "live", "devmem", "poke", "10.0.0.99", "0x10000000", "0x00000001",
    )
    assert result.returncode == 2
    combined = result.stdout + result.stderr
    assert "--yes-i-know-what-im-doing" in combined


# ---------------------------------------------------------------------------
# devmem engine — peek
# ---------------------------------------------------------------------------


def test_parse_devmem_output_busybox():
    assert devmem.parse_devmem_output("0xC501\n") == 0xC501
    assert devmem.parse_devmem_output(
        "Value at address 0x43C00000 (...): 0xDEADBEEF\n"
    ) == 0xDEADBEEF
    assert devmem.parse_devmem_output("not hex here") is None


def test_peek_decodes_value_via_mock_ssh():
    issued: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        issued.append(cmd)
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        if "devmem" in cmd:
            return "0xC501\n"
        return ""

    result = asyncio.run(
        devmem.peek("1.2.3.4", 0x43C00000, width=32, ssh=fake_ssh)
    )
    assert result.value == 0xC501
    assert result.value_hex == "0x0000C501"
    assert result.error is None
    # All commands must be READ-only (no write-form devmem).
    for cmd in issued:
        if "devmem" in cmd and "command -v" not in cmd:
            tokens = cmd.split()
            dev_idx = next(
                (i for i, t in enumerate(tokens) if t.endswith("devmem")), -1
            )
            assert dev_idx >= 0
            after = tokens[dev_idx + 1 :]
            shell_sugar = {"2>&1", "||", "true", "&&", "false", "2>/dev/null"}
            meaningful = [
                t for t in after
                if t and t not in shell_sugar and not t.startswith("2>")
            ]
            assert len(meaningful) <= 2, f"devmem write detected: {cmd!r}"


def test_peek_handles_ssh_failure():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return None

    result = asyncio.run(devmem.peek("1.2.3.4", 0x10000000, ssh=fake_ssh))
    assert result.value is None
    assert result.error is not None


def test_peek_handles_missing_devmem():
    async def fake_ssh(ip, user, password, cmd, timeout):
        if "command -v devmem" in cmd:
            return "MISSING\n"
        return "0xC501\n"

    result = asyncio.run(devmem.peek("1.2.3.4", 0x10000000, ssh=fake_ssh))
    assert any("devmem not found" in n for n in result.notes)


def test_peek_rejects_bad_width():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return "0x0\n"
    with pytest.raises(ValueError):
        asyncio.run(devmem.peek("1.2.3.4", 0x10000000, width=24, ssh=fake_ssh))


def test_peek_as_dict_shape():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return "0x0000ABCD\n"

    result = asyncio.run(devmem.peek("1.2.3.4", 0x10000000, ssh=fake_ssh))
    d = result.as_dict()
    assert d["target"] == "1.2.3.4"
    assert d["address"] == "0x10000000"
    assert d["width"] == 32


# ---------------------------------------------------------------------------
# devmem engine — poke (double-gated)
# ---------------------------------------------------------------------------


def test_poke_refuses_without_confirmation():
    """confirmed=False (the default) must refuse without contacting SSH."""
    issued: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        issued.append(cmd)
        return "ok"

    result = asyncio.run(
        devmem.poke(
            "1.2.3.4", 0x10000000, 0x1, confirmed=False, ssh=fake_ssh,
        )
    )
    assert result.refused is True
    assert "--yes-i-know-what-im-doing" in (result.refusal_reason or "")
    # Critical: no SSH command must have been issued.
    assert issued == [], "poke without --yes-i-know-what-im-doing must NOT contact target"


def test_poke_refuses_dangerous_address_even_with_flag():
    """The dangerous-address blocklist is final — even with confirmed=True."""
    issued: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        issued.append(cmd)
        return "ok"

    # FPGA CTRL_REG @ stock AXI base 0x43C00000 — load-bearing blocklist entry.
    result = asyncio.run(
        devmem.poke(
            "1.2.3.4", 0x43C00000, 0xDEAD, confirmed=True, ssh=fake_ssh,
        )
    )
    assert result.refused is True
    assert "blocklist" in (result.refusal_reason or "").lower()
    assert "FPGA_CTRL_REG" in (result.refusal_reason or "")
    # Critical: no SSH must have happened.
    assert issued == [], "blocked address must NOT contact target"


def test_poke_blocklist_covers_braiins_bases():
    """Each Braiins s9io sub-core base must be blocked at offset 0."""
    for base in (0x43C50000, 0x43C60000, 0x43C70000):
        bad, why = devmem.is_dangerous(base)
        assert bad, f"Braiins base 0x{base:08X} must be in blocklist"
        assert why is not None


def test_poke_blocklist_covers_iic_command():
    """The FPGA IIC tunnel range must be blocked (dsPIC fw=0x86 risk)."""
    # Anywhere in the 0x43C00030..0x43C0003F range
    bad, why = devmem.is_dangerous(0x43C00034)
    assert bad
    assert why is not None and "IIC" in why


def test_poke_blocklist_covers_am335x_gpio_power():
    """AM335x GPIO1 DATA_OUT (board enable / ASIC reset) must be blocked."""
    bad, why = devmem.is_dangerous(0x4804C13C)
    assert bad
    assert why is not None


def test_poke_blocklist_covers_amlogic_pwr_en():
    """Amlogic PWR_EN GPIO window must be blocked."""
    bad, why = devmem.is_dangerous(0xFF634410)
    assert bad
    assert why is not None and "PWR_EN" in why


def test_poke_safe_address_accepts_with_flag():
    """A non-blocklisted address with confirmed=True must issue the SSH."""
    issued: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        issued.append(cmd)
        return "ok\n"

    # 0x40000000 is safely outside every blocklist range.
    safe_addr = 0x40000000
    bad, _ = devmem.is_dangerous(safe_addr)
    assert not bad, "fixture sanity: chosen address must be safe"

    result = asyncio.run(
        devmem.poke(
            "1.2.3.4", safe_addr, 0x1, confirmed=True, ssh=fake_ssh,
        )
    )
    assert result.refused is False
    assert result.error is None
    # The exact write-form devmem command must have been issued.
    assert any("devmem" in cmd and "0x40000000" in cmd.upper() or "0x40000000" in cmd
               for cmd in issued), f"devmem write not issued; got: {issued!r}"


def test_poke_handles_ssh_failure_with_flag_and_safe_address():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return None

    result = asyncio.run(
        devmem.poke(
            "1.2.3.4", 0x40000000, 0x1, confirmed=True, ssh=fake_ssh,
        )
    )
    assert result.refused is False
    assert result.error is not None


def test_poke_rejects_bad_width():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return "ok"
    with pytest.raises(ValueError):
        asyncio.run(
            devmem.poke(
                "1.2.3.4", 0x40000000, 0x1, width=24,
                confirmed=True, ssh=fake_ssh,
            )
        )


def test_is_dangerous_overlap_at_lower_byte():
    """A 32-bit poke that overlaps a blocked range by even one byte is rejected."""
    # Stock FPGA CTRL_REG is 0x43C00000..0x43C00003. A 32-bit write at
    # 0x43BFFFFE would touch 0x43BFFFFE..0x43C00001 — overlaps by 2 bytes.
    bad, _ = devmem.is_dangerous(0x43BFFFFE, width=32)
    assert bad


def test_is_dangerous_no_overlap_just_outside():
    bad, _ = devmem.is_dangerous(0x43BFFFFC, width=32)
    assert not bad  # 0x43BFFFFC..0x43BFFFFF ends one byte before the block


# ---------------------------------------------------------------------------
# probe-chain engine
# ---------------------------------------------------------------------------


def test_probe_chain_profiles_present():
    profs = probe_chain.list_profiles()
    assert "am3-bb-serial" in profs
    assert "am3-aml-serial" in profs
    assert "cv1835-soc" in profs
    assert "am2-zynq-fpga" in profs


def test_probe_chain_amlogic_profile_is_offline_only_and_never_contacts_target():
    calls: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        calls.append(cmd)
        raise AssertionError("offline-only profile must not invoke SSH")

    result = asyncio.run(
        probe_chain.probe_chain(
            "1.2.3.4", chain=0, profile="am3-aml-serial", ssh=fake_ssh
        )
    )
    assert calls == []
    assert result.command_issued == ""
    assert result.chips_seen == 0
    assert result.error is not None
    assert "offline-only" in result.error


def test_probe_chain_rejects_unknown_profile():
    with pytest.raises(KeyError):
        asyncio.run(
            probe_chain.probe_chain("1.2.3.4", 0, profile="nope")
        )


def test_probe_chain_serial_decodes_getaddress_response():
    """Mock SSH returns od-formatted hex; expect chip frames to decode."""
    issued: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        issued.append(cmd)
        # Three 4-byte chip frames: chip 0x1362 @ addr 0x00, chip 0x1362
        # @ addr 0x02, chip 0x1362 @ addr 0x04.
        return (
            "13 62 00 00\n"
            "13 62 02 00\n"
            "13 62 04 00\n"
        )

    result = asyncio.run(
        probe_chain.probe_chain(
            "1.2.3.4",
            chain=0,
            profile="am3-bb-serial",
            ssh=fake_ssh,
        )
    )
    assert result.error is None
    assert result.chips_seen == 3
    assert result.responses[0].chip_id == 0x1362
    assert result.responses[1].address == 0x02
    assert result.uart == "/dev/ttyS1"  # profile default for chain 0

    # The issued command must NOT contain any per-chip init write —
    # only one printf of 4 bytes + a passive read.
    for cmd in issued:
        # We allow stty / printf / dd / od / sleep / timeout. We forbid
        # the BM init-write byte sequences (A8 / 3C / MiscCtrl etc.).
        assert "0xA8" not in cmd and "\\xa8" not in cmd.lower()
        assert "0x3C" not in cmd and "\\x3c" not in cmd.lower()


def test_probe_chain_handles_ssh_failure():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return None

    result = asyncio.run(
        probe_chain.probe_chain(
            "1.2.3.4", chain=0, profile="am3-bb-serial", ssh=fake_ssh,
        )
    )
    assert result.error == "ssh command failed"


def test_probe_chain_chain_index_out_of_range():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return "00 00 00 00"

    result = asyncio.run(
        probe_chain.probe_chain(
            "1.2.3.4", chain=99, profile="am3-bb-serial", ssh=fake_ssh,
        )
    )
    assert result.error is not None
    assert "out of range" in result.error


def test_probe_chain_uart_override_cannot_escape_profile_binding():
    calls: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        calls.append(cmd)
        return "01 02 00 00"

    result = asyncio.run(
        probe_chain.probe_chain(
            "1.2.3.4",
            chain=0,
            profile="am3-bb-serial",
            uart="/dev/ttyAML1",
            baud=3000000,
            ssh=fake_ssh,
        )
    )
    assert result.uart == "/dev/ttyAML1"
    assert result.baud == 3000000
    assert result.error is not None
    assert "not admitted by profile" in result.error
    assert result.command_issued == ""
    assert calls == []


def test_probe_chain_fpga_profile_warns_not_supported_via_shell():
    """The am2-zynq-fpga profile cannot drive AXI FIFO from a shell."""
    async def fake_ssh(ip, user, password, cmd, timeout):
        return ""

    result = asyncio.run(
        probe_chain.probe_chain(
            "1.2.3.4", chain=0, profile="am2-zynq-fpga", ssh=fake_ssh,
        )
    )
    assert result.error is not None
    assert any("fpga-mmap" in n for n in result.notes)


def test_probe_chain_result_as_dict_shape():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return "13 62 00 00"

    result = asyncio.run(
        probe_chain.probe_chain(
            "1.2.3.4", chain=0, profile="am3-bb-serial", ssh=fake_ssh,
        )
    )
    d = result.as_dict()
    assert d["target"] == "1.2.3.4"
    assert d["chain"] == 0
    assert d["uart"] == "/dev/ttyS1"
    assert d["responses"][0]["chip_id"] == "0x1362"


def test_parse_chip_responses_truncates_partial_frame():
    """Bytes that don't form a whole 4-byte frame are dropped."""
    # 6 bytes → 1 full frame, 2 left over (dropped).
    out = probe_chain.parse_chip_responses("13 62 00 00 13 62")
    assert len(out) == 1
    assert out[0].chip_id == 0x1362


# ---------------------------------------------------------------------------
# fpga regdump engine
# ---------------------------------------------------------------------------


def test_fpga_regdump_lists_known_bitstreams():
    assert set(fpga_regdump.list_bitstreams()) >= {"stock", "braiins", "dcent"}


def test_fpga_regdump_rejects_unknown_bitstream():
    with pytest.raises(KeyError):
        asyncio.run(fpga_regdump.regdump("1.2.3.4", bitstream="nope"))


def test_fpga_regdump_stock_single_base():
    """Stock profile has one AXI base."""
    async def fake_ssh(ip, user, password, cmd, timeout):
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        return "0x0000C501\n"

    result = asyncio.run(
        fpga_regdump.regdump("1.2.3.4", bitstream="stock", ssh=fake_ssh)
    )
    assert result.bitstream == "stock"
    assert len(result.bases) == 1
    assert result.bases[0].base == 0x43C00000
    assert len(result.bases[0].registers) > 0


def test_fpga_regdump_braiins_three_bases():
    """Braiins profile must walk 3 s9io sub-cores."""
    async def fake_ssh(ip, user, password, cmd, timeout):
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        return "0xDEADBEEF\n"

    result = asyncio.run(
        fpga_regdump.regdump("1.2.3.4", bitstream="braiins", ssh=fake_ssh)
    )
    assert result.bitstream == "braiins"
    base_addrs = sorted(b.base for b in result.bases)
    assert base_addrs == [0x43C50000, 0x43C60000, 0x43C70000]


def test_fpga_regdump_read_only_commands():
    """All issued commands must be `devmem 0xADDR 32` (read form)."""
    issued: list[str] = []

    async def fake_ssh(ip, user, password, cmd, timeout):
        issued.append(cmd)
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        return "0x00000000\n"

    asyncio.run(
        fpga_regdump.regdump("1.2.3.4", bitstream="stock", ssh=fake_ssh)
    )
    SHELL_SUGAR = {"2>&1", "||", "true", "&&", "false", "2>/dev/null"}
    for cmd in issued:
        if "devmem" in cmd and "command -v" not in cmd:
            tokens = cmd.split()
            dev_idx = next(
                (i for i, t in enumerate(tokens) if t.endswith("devmem")), -1
            )
            assert dev_idx >= 0
            after = tokens[dev_idx + 1 :]
            meaningful = [
                t for t in after
                if t and t not in SHELL_SUGAR and not t.startswith("2>")
            ]
            assert len(meaningful) <= 2, f"devmem write detected: {cmd!r}"


def test_fpga_regdump_as_dict_shape():
    async def fake_ssh(ip, user, password, cmd, timeout):
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        return "0x12345678\n"

    result = asyncio.run(
        fpga_regdump.regdump("1.2.3.4", bitstream="stock", ssh=fake_ssh)
    )
    d = result.as_dict()
    assert d["target"] == "1.2.3.4"
    assert d["bitstream"] == "stock"
    assert "bases" in d
    assert d["bases"][0]["base"] == "0x43C00000"


def test_fpga_regdump_dcent_alias_currently_mirrors_stock():
    """The dcent profile shares stock's surface (reserved for future divergence)."""
    async def fake_ssh(ip, user, password, cmd, timeout):
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        return "0x0\n"

    result = asyncio.run(
        fpga_regdump.regdump("1.2.3.4", bitstream="dcent", ssh=fake_ssh)
    )
    assert result.bases[0].base == 0x43C00000


# ---------------------------------------------------------------------------
# CLI flag invariant
# ---------------------------------------------------------------------------


def test_poke_confirm_flag_constant_is_load_bearing():
    """The destructive-confirm flag is the EXACT literal documented."""
    from dcent_toolbox.cli.commands import live as live_cli
    assert live_cli.POKE_CONFIRM_FLAG == "--yes-i-know-what-im-doing"


# ---------------------------------------------------------------------------
# Unified output-format contract (CLI-1 / PB-10)
# ---------------------------------------------------------------------------


def test_live_subcommands_no_local_output_enum():
    """The divergent local ``--output`` enum must be gone; the unified
    ``--format`` selector takes its place on every live subcommand."""
    for argv in (
        ("devmem", "peek"),
        ("devmem", "poke"),
        ("probe-chain",),
        ("fpga", "regdump"),
    ):
        result = _run_module("live", *argv, "--help")
        assert result.returncode == 0, result.stderr
        combined = result.stdout + result.stderr
        assert "--output " not in combined and "--output\n" not in combined, (
            f"live {' '.join(argv)} still exposes --output"
        )
        assert "--format" in combined, (
            f"live {' '.join(argv)} missing unified --format"
        )


def test_live_devmem_poke_refusal_honors_csv_format():
    """A poke refused for lack of the safety flag, in --csv mode, must
    emit a CSV row (not a silent table) and still exit nonzero."""
    result = _run_module(
        "live", "devmem", "poke", "10.0.0.99", "0x10000000", "0x1", "--csv",
    )
    assert result.returncode == 2
    # CSV header present — proves --csv was honored, not swallowed.
    assert "refused" in result.stdout
    assert "refusal_reason" in result.stdout
