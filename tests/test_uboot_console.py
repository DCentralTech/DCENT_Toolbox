"""Unit tests for the pyserial-based U-Boot console automation library.

All offline: no real serial port, no network, no real hardware. Every driver
test drives a :class:`FakeSerial` transport. pyserial itself is never required
(the driver reuses the injected fake), and the one pyserial-absence test
monkeypatches the lazy importer so it works whether or not pyserial is installed.
"""

from __future__ import annotations

import builtins

import pytest

from dcent_toolbox.exploits import uboot_console as uc
from dcent_toolbox.exploits.uboot_console import (
    FakeSerial,
    InterruptResult,
    SerialDriverUnavailable,
    SerialTerminalSpec,
    UART_PINOUT_TABLE,
    UbootConsoleDriver,
    UartBoardClass,
    build_env_flip,
    build_fw_setenv_argv,
    build_getenv_command,
    build_loadb_boot_without_flash,
    build_root_shell_envflip,
    build_setenv_command,
    build_terminal_spec,
    build_tftp_boot_without_flash,
    detect_autoboot_window,
    detect_uboot_prompt,
    get_uart_pinout,
    parse_printenv_output,
    plan_uboot_console_session,
    PROOF_AUTOBOOT_WINDOW_MISSED,
    PROOF_INTERRUPT_UNKNOWN,
    PROOF_PROMPT_REACHED,
    render_fw_setenv_cmdline,
)


# Deterministic clock so the read loops never depend on wall-clock time.
class _FakeClock:
    def __init__(self):
        self.t = 0.0

    def now(self) -> float:
        return self.t

    def sleep(self, dt: float) -> None:
        self.t += dt


def _driver_with(rx_chunks, **kw):
    clock = _FakeClock()
    fake = FakeSerial(rx_chunks)
    drv = UbootConsoleDriver(
        board_class=UartBoardClass.AM335X_BB18,
        transport=fake,
        clock=clock.now,
        sleep=clock.sleep,
        **kw,
    )
    return drv, fake, clock


# ---------------------------------------------------------------------------
# Pinout table
# ---------------------------------------------------------------------------


def test_pinout_table_covers_all_board_classes():
    for bc in UartBoardClass:
        assert bc in UART_PINOUT_TABLE
        po = get_uart_pinout(bc)
        assert po.board_class is bc
        assert po.pin_order == ("GND", "TX", "RX", "VCC")
        assert po.voltage == "3.3V"
        assert po.baud > 0


def test_bb18_is_the_loadbearing_79_capture_header():
    po = get_uart_pinout(UartBoardClass.AM335X_BB18)
    assert po.header_label == "J1"
    assert po.baud == 115200
    assert "no secure boot" in po.notes.lower()
    # fw_setenv / libubootenv rule is named in the notes (load-bearing).
    assert "fw_setenv" in po.notes


def test_zynq_s9_has_9600_fallback_baud():
    po = get_uart_pinout(UartBoardClass.ZYNQ_S9)
    assert po.baud == 115200
    assert po.fallback_baud == 9600


def test_crossover_wiring_never_drives_vcc():
    wiring = get_uart_pinout(UartBoardClass.AM335X_BB18).crossover_wiring()
    joined = "\n".join(wiring).lower()
    assert "do not connect" in joined
    assert "adapter tx" in joined and "board rx" in joined


# ---------------------------------------------------------------------------
# Terminal spec + detect predicates
# ---------------------------------------------------------------------------


def test_terminal_spec_mode_is_8n1():
    spec = build_terminal_spec(UartBoardClass.AM335X_BB18)
    assert spec.mode == "8N1"
    assert spec.baud == 115200


def test_detect_autoboot_window_matches_known_banners():
    spec = SerialTerminalSpec(baud=115200)
    assert detect_autoboot_window("Hit any key to stop autoboot:  3", spec)
    assert detect_autoboot_window("Press SPACE to abort", spec)
    assert not detect_autoboot_window("Starting kernel ...", spec)


def test_detect_uboot_prompt():
    spec = SerialTerminalSpec(baud=115200)
    assert detect_uboot_prompt("=> ", spec)
    assert detect_uboot_prompt("U-Boot# ", spec)
    assert not detect_uboot_prompt("login: ", spec)


# ---------------------------------------------------------------------------
# Command construction (pure)
# ---------------------------------------------------------------------------


def test_build_setenv_and_getenv_commands():
    assert build_setenv_command("bootcmd", "run sd_boot") == "setenv bootcmd run sd_boot"
    assert build_setenv_command("bootdelay", "") == "setenv bootdelay"  # clear
    assert build_getenv_command("bootcmd") == "printenv bootcmd"


def test_setenv_rejects_bad_var_names():
    with pytest.raises(ValueError):
        build_setenv_command("", "x")
    with pytest.raises(ValueError):
        build_setenv_command("bad name", "x")


def test_parse_printenv_output_extracts_value_and_skips_echo():
    out = "printenv bootcmd\r\nbootcmd=run nandboot\r\n=> "
    assert parse_printenv_output(out, "bootcmd") == "run nandboot"
    assert parse_printenv_output(out, "missing") is None


def test_build_env_flip_default_is_nondestructive_and_ordered():
    seq = build_env_flip({"bootcmd": "run sd_boot", "bootdelay": "0"})
    assert seq.destructive is False
    # print-before-change ordering: both printenv come before any setenv.
    cmds = seq.commands
    last_print = max(i for i, c in enumerate(cmds) if c.startswith("printenv "))
    first_set = min(i for i, c in enumerate(cmds) if c.startswith("setenv "))
    assert last_print < first_set
    assert "saveenv" not in cmds
    assert "boot" not in cmds


def test_build_env_flip_save_is_destructive_and_appends_saveenv():
    seq = build_env_flip({"bootcmd": "x"}, save=True, boot_after=True)
    assert seq.destructive is True
    assert seq.commands[-2:] == ("saveenv", "boot")


def test_build_env_flip_requires_assignments():
    with pytest.raises(ValueError):
        build_env_flip({})


def test_root_shell_envflip_oneshot_is_safe():
    seq = build_root_shell_envflip(save=False)
    assert seq.destructive is False
    assert "init=/bin/sh" in " ".join(seq.commands)
    assert "saveenv" not in seq.commands


def test_tftp_and_loadb_boot_without_flash_are_nondestructive():
    tftp = build_tftp_boot_without_flash(serverip="10.0.0.1", ipaddr="10.0.0.2")
    assert tftp.destructive is False
    assert any(c.startswith("tftpboot ") for c in tftp.commands)
    assert tftp.commands[-1].startswith("bootm ")

    lb = build_loadb_boot_without_flash()
    assert lb.destructive is False
    assert lb.commands[0].startswith("loadb ")
    assert lb.commands[-1].startswith("bootm ")


def test_fw_setenv_argv_is_a_list_no_shell():
    argv = build_fw_setenv_argv("bootcmd", "run sd_boot")
    assert argv == ["fw_setenv", "bootcmd", "run sd_boot"]
    # rendered for review is quoted (no shell injection surface)
    assert render_fw_setenv_cmdline("bootcmd", "a; rm -rf /") == \
        "fw_setenv bootcmd 'a; rm -rf /'"
    with pytest.raises(ValueError):
        build_fw_setenv_argv("", "x")


# ---------------------------------------------------------------------------
# Plan builder
# ---------------------------------------------------------------------------


def test_plan_defaults_to_confirmation_required_and_contacts_nothing():
    plan = plan_uboot_console_session(UartBoardClass.AM335X_BB18)
    d = plan.to_dict()
    assert d["device_contact"] == "none"
    assert d["proof_ladder_state"] == "confirmation_required"
    assert d["confirmation_state"] == "required"
    # default sequences are the non-destructive levers only
    assert all(not s["destructive"] for s in d["sequences"])


def test_plan_confirm_flips_state_but_still_opens_no_port():
    plan = plan_uboot_console_session(UartBoardClass.ZYNQ_S9, confirm=True)
    d = plan.to_dict()
    assert d["proof_ladder_state"] == "dry_run_ready"
    assert d["confirmation_state"] == "acknowledged_yes"
    assert d["device_contact"] == "none"
    # S9 fallback baud surfaces in the terminal block + caveats
    assert d["terminal"]["fallback_baud"] == 9600
    assert any("9600" in c for c in d["caveats"])


# ---------------------------------------------------------------------------
# Driver: opt-in gate + pyserial degradation
# ---------------------------------------------------------------------------


def test_driver_refuses_real_port_without_confirm_live():
    drv = UbootConsoleDriver(port="COM5", confirm_live=False)
    assert drv.is_open is False
    with pytest.raises(RuntimeError):
        drv.open()


def test_driver_live_open_needs_a_port():
    drv = UbootConsoleDriver(port=None, confirm_live=True)
    with pytest.raises(ValueError):
        drv.open()


def test_driver_with_injected_transport_never_needs_a_real_port():
    drv, fake, _ = _driver_with([b"=> "])
    # injected transport is reused as-is; open() returns it, no pyserial needed
    assert drv.open() is fake
    assert drv.is_open is True
    drv.close()
    assert drv.is_open is False
    assert fake.closed is True


def test_pyserial_missing_raises_clear_message(monkeypatch):
    """When pyserial can't be imported, a live open degrades with a clear hint.

    We simulate absence by making the lazy importer fail, independent of whether
    pyserial is actually installed in this environment.
    """
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "serial" or name.startswith("serial."):
            raise ImportError("simulated missing pyserial")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    assert uc.pyserial_available() is False

    drv = UbootConsoleDriver(port="COM5", confirm_live=True)
    with pytest.raises(SerialDriverUnavailable) as ei:
        drv.open()
    assert "pip install" in str(ei.value)


# ---------------------------------------------------------------------------
# Driver: autoboot-interrupt logic against the fake transport
# ---------------------------------------------------------------------------


def test_interrupt_autoboot_reaches_prompt_after_mashing():
    # board emits the banner first, then the prompt once a key is mashed
    drv, fake, _ = _driver_with([
        b"U-Boot 2018.03\r\nHit any key to stop autoboot:  3 \r\n",
        b"",  # one quiet poll
        b"=> ",
    ])
    res = drv.interrupt_autoboot(watch_seconds=5.0)
    assert isinstance(res, InterruptResult)
    assert res.interrupted is True
    assert res.saw_autoboot_banner is True
    assert res.proof_ladder_state == PROOF_PROMPT_REACHED
    # the abort key (SPACE) was actually written at least once
    assert any(b" " == w for w in fake.written) or b" " in b"".join(fake.written)


def test_interrupt_autoboot_window_missed_is_not_success():
    # board boots straight through — no banner, no prompt
    drv, _, _ = _driver_with([
        b"Starting kernel ...\r\n",
        b"Welcome to Linux\r\n",
    ])
    res = drv.interrupt_autoboot(watch_seconds=2.0)
    assert res.interrupted is False
    assert res.saw_autoboot_banner is False
    assert res.proof_ladder_state == PROOF_AUTOBOOT_WINDOW_MISSED


def test_interrupt_autoboot_banner_but_no_prompt_is_unknown_not_success():
    # banner appears but the prompt never does (e.g. wrong baud garbled it)
    drv, _, _ = _driver_with([
        b"Hit any key to stop autoboot:  3 \r\n",
    ])
    res = drv.interrupt_autoboot(watch_seconds=2.0)
    assert res.interrupted is False
    assert res.saw_autoboot_banner is True
    # honest: UNKNOWN, never reported as interrupted/success on a quiet line
    assert res.proof_ladder_state == PROOF_INTERRUPT_UNKNOWN


def test_interrupt_autoboot_prompt_already_present():
    drv, _, _ = _driver_with([b"=> "])
    res = drv.interrupt_autoboot(watch_seconds=1.0)
    assert res.interrupted is True
    assert res.proof_ladder_state == PROOF_PROMPT_REACHED


# ---------------------------------------------------------------------------
# Driver: env get/set/flip over the fake transport
# ---------------------------------------------------------------------------


def test_get_env_parses_value_from_console():
    drv, fake, _ = _driver_with([
        b"printenv bootcmd\r\nbootcmd=run nandboot\r\n=> ",
    ])
    val = drv.get_env("bootcmd")
    assert val == "run nandboot"
    assert "printenv bootcmd" in fake.written_text


def test_get_env_returns_none_when_absent_no_fabrication():
    drv, _, _ = _driver_with([b"printenv nope\r\n## Error: \"nope\" not defined\r\n=> "])
    assert drv.get_env("nope") is None


def test_set_env_writes_setenv_line():
    drv, fake, _ = _driver_with([b"=> ", b"=> "])
    drv.set_env("bootcmd", "run sd_boot")
    assert "setenv bootcmd run sd_boot" in fake.written_text


def test_flip_env_ram_only_does_not_emit_saveenv():
    drv, fake, _ = _driver_with([b"=> "] * 6)
    seq = drv.flip_env({"bootcmd": "run sd_boot"})
    assert seq.destructive is False
    assert "saveenv" not in fake.written_text
    assert "setenv bootcmd run sd_boot" in fake.written_text


def test_flip_env_destructive_save_requires_explicit_confirm():
    drv, fake, _ = _driver_with([b"=> "] * 6)
    with pytest.raises(PermissionError):
        drv.flip_env({"bootcmd": "x"}, save=True)
    # nothing destructive was written
    assert "saveenv" not in fake.written_text


def test_flip_env_destructive_save_with_confirm_emits_saveenv():
    drv, fake, _ = _driver_with([b"=> "] * 8)
    seq = drv.flip_env({"bootcmd": "x"}, save=True, confirm_destructive=True)
    assert seq.destructive is True
    assert "saveenv" in fake.written_text


# ---------------------------------------------------------------------------
# Driver: boot-without-flash gating
# ---------------------------------------------------------------------------


def test_boot_without_flash_requires_confirm():
    drv, fake, _ = _driver_with([b"=> "] * 6)
    with pytest.raises(PermissionError):
        drv.boot_without_flash_tftp(serverip="10.0.0.1", ipaddr="10.0.0.2")
    assert "tftpboot" not in fake.written_text


def test_boot_without_flash_with_confirm_drives_sequence():
    drv, fake, _ = _driver_with([b"=> "] * 6)
    seq = drv.boot_without_flash_tftp(
        serverip="10.0.0.1", ipaddr="10.0.0.2", confirm=True
    )
    assert seq.destructive is False
    assert "tftpboot" in fake.written_text
    assert "bootm" in fake.written_text


# ---------------------------------------------------------------------------
# Context manager
# ---------------------------------------------------------------------------


def test_driver_context_manager_closes_transport():
    fake = FakeSerial([b"=> "])
    clock = _FakeClock()
    with UbootConsoleDriver(
        transport=fake, clock=clock.now, sleep=clock.sleep
    ) as drv:
        assert drv.is_open is True
    assert fake.closed is True
