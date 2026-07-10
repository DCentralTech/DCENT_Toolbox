"""Unit tests for the pyserial LIVE driver added behind the locked_install
U-Boot console planner (P3 — PLANNER_ONLY -> AUTOMATED).

ALL OFFLINE: no real serial port, no network, no hardware. Every driver test
drives a :class:`FakeSerial`. pyserial itself is never required (the driver
reuses the injected fake); the one pyserial-absence test monkeypatches the lazy
importer so it works whether or not pyserial is installed.

This module targets ``dcent_toolbox.locked_install.uboot_console`` (the planner
that ``plan_uboot_console_session`` lives in). The pre-existing
``test_uboot_console.py`` covers the separate ``exploits.uboot_console`` copy.
"""

from __future__ import annotations

import builtins

import pytest

from dcent_toolbox.locked_install import uboot_console as uc
from dcent_toolbox.locked_install.uboot_console import (
    FakeSerial,
    InterruptResult,
    PROOF_AUTOBOOT_WINDOW_MISSED,
    PROOF_INTERRUPT_UNKNOWN,
    PROOF_PROMPT_REACHED,
    SerialDriverUnavailable,
    SerialTerminalSpec,
    UartBoardClass,
    UbootConsoleDriver,
    build_getenv_command,
    build_setenv_command,
    build_terminal_spec,
    detect_autoboot_window,
    detect_uboot_prompt,
    parse_printenv_output,
    plan_uboot_console_session,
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
# Terminal spec + detect predicates (pure)
# ---------------------------------------------------------------------------


def test_terminal_spec_mode_is_8n1_and_has_mash_params():
    spec = build_terminal_spec(UartBoardClass.AM335X_BB18)
    assert spec.mode == "8N1"
    assert spec.baud == 115200
    assert spec.interrupt_mash_seconds > 0
    assert spec.interrupt_mash_interval > 0


def test_detect_autoboot_window_and_prompt():
    spec = SerialTerminalSpec(baud=115200)
    assert detect_autoboot_window("Hit any key to stop autoboot:  3", spec)
    assert detect_autoboot_window("Press SPACE to abort", spec)
    assert not detect_autoboot_window("Starting kernel ...", spec)
    assert detect_uboot_prompt("=> ", spec)
    assert detect_uboot_prompt("U-Boot# ", spec)
    assert not detect_uboot_prompt("login: ", spec)


def test_parse_printenv_output_extracts_value_and_skips_echo():
    out = "printenv bootcmd\r\nbootcmd=run nandboot\r\n=> "
    assert parse_printenv_output(out, "bootcmd") == "run nandboot"
    assert parse_printenv_output(out, "missing") is None


def test_console_setenv_getenv_builders():
    assert build_setenv_command("bootcmd", "run sd_boot") == "setenv bootcmd run sd_boot"
    assert build_setenv_command("bootdelay", "") == "setenv bootdelay"  # clear
    assert build_getenv_command("bootcmd") == "printenv bootcmd"
    with pytest.raises(ValueError):
        build_setenv_command("", "x")
    with pytest.raises(ValueError):
        build_setenv_command("bad name", "x")


# ---------------------------------------------------------------------------
# Plan now reports the live driver sits behind it
# ---------------------------------------------------------------------------


def test_plan_reports_pyserial_availability_and_driver_behind_it():
    plan = plan_uboot_console_session(UartBoardClass.AM335X_BB18)
    d = plan.to_dict()
    assert d["device_contact"] == "none"
    assert "pyserial_available" in d
    # the caveat now names the UbootConsoleDriver, not "no driver exists"
    assert any("UbootConsoleDriver" in c for c in d["caveats"])
    assert all(not s["destructive"] for s in d["sequences"])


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
    assert drv.open() is fake
    assert drv.is_open is True
    drv.close()
    assert drv.is_open is False
    assert fake.closed is True


def test_pyserial_missing_raises_clear_message(monkeypatch):
    """A live open degrades with a clear pip-install hint when pyserial is gone."""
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
    # the abort key (SPACE) was actually written
    assert b" " in b"".join(fake.written)


def test_interrupt_autoboot_window_missed_is_not_success():
    drv, _, _ = _driver_with([
        b"Starting kernel ...\r\n",
        b"Welcome to Linux\r\n",
    ])
    res = drv.interrupt_autoboot(watch_seconds=2.0)
    assert res.interrupted is False
    assert res.saw_autoboot_banner is False
    assert res.proof_ladder_state == PROOF_AUTOBOOT_WINDOW_MISSED


def test_interrupt_autoboot_banner_but_no_prompt_is_unknown_not_success():
    drv, _, _ = _driver_with([
        b"Hit any key to stop autoboot:  3 \r\n",
    ])
    res = drv.interrupt_autoboot(watch_seconds=2.0)
    assert res.interrupted is False
    assert res.saw_autoboot_banner is True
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


def test_flip_env_requires_assignments():
    drv, _, _ = _driver_with([b"=> "])
    with pytest.raises(ValueError):
        drv.flip_env({})


def test_flip_env_destructive_save_requires_explicit_confirm():
    drv, fake, _ = _driver_with([b"=> "] * 6)
    with pytest.raises(PermissionError):
        drv.flip_env({"bootcmd": "x"}, save=True)
    assert "saveenv" not in fake.written_text


def test_flip_env_destructive_save_with_confirm_emits_saveenv():
    drv, fake, _ = _driver_with([b"=> "] * 8)
    seq = drv.flip_env({"bootcmd": "x"}, save=True, confirm_destructive=True)
    assert seq.destructive is True
    assert "saveenv" in fake.written_text


# ---------------------------------------------------------------------------
# Driver: root-shell drive (the P3 headline) + boot-without-flash gating
# ---------------------------------------------------------------------------


def test_drive_root_shell_requires_confirm():
    drv, fake, _ = _driver_with([b"=> "] * 6)
    with pytest.raises(PermissionError):
        drv.drive_root_shell()
    assert "init=/bin/sh" not in fake.written_text


def test_drive_root_shell_with_confirm_drives_init_binsh_and_boot():
    drv, fake, _ = _driver_with([b"=> "] * 6)
    seq = drv.drive_root_shell(confirm=True)
    assert seq.destructive is False  # RAM-only by default
    txt = fake.written_text
    assert "setenv bootargs ${bootargs} init=/bin/sh" in txt
    assert "boot" in txt
    assert "saveenv" not in txt


def test_drive_root_shell_persistent_save_is_destructive():
    drv, fake, _ = _driver_with([b"=> "] * 8)
    seq = drv.drive_root_shell(save=True, confirm=True)
    assert seq.destructive is True
    assert "saveenv" in fake.written_text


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


def test_run_fw_setenv_builds_argv_does_not_write_port():
    drv, fake, _ = _driver_with([b"=> "])
    argv = drv.run_fw_setenv("bootcmd", "run sd_boot")
    assert argv == ["fw_setenv", "bootcmd", "run sd_boot"]
    # building the argv writes nothing to the serial line (it is a Linux-shell
    # command for the SSH/exec layer, not a console command).
    assert fake.written == []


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
