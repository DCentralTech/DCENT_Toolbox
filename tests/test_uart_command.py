# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for `dcent uart` — read/plan are hardware-free; flash is fail-closed.

Every test drives the command's ``run_*`` handlers directly with an argparse
Namespace, so no serial port is ever opened and pyserial is never required.
"""

from __future__ import annotations

import argparse

import pytest

from dcent_toolbox.cli.commands import uart


def _ns(**kw):
    kw.setdefault("uart_format", "json")
    kw.setdefault("output_format", "json")
    return argparse.Namespace(**kw)


def _capture(capsys):
    import json
    out = capsys.readouterr().out
    return json.loads(out)


# ── registration ─────────────────────────────────────────────────────────────
def test_uart_registers_in_cli():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    uart.register(sub)
    args = parser.parse_args(["uart", "list-ports"])
    assert args.func is uart.run_list_ports


def test_uart_wait_reports_only_new_adapter_ports(capsys, monkeypatch):
    port = uart.serial_discovery.SerialPortInfo("COM7", vid=0x10C4, pid=0xEA60)
    monkeypatch.setattr(uart.serial_discovery, "wait_for_new_adapters", lambda timeout: (port,))
    assert uart.run_list_ports(_ns(wait_for_adapter=10)) == 0
    result = _capture(capsys)
    assert result["state"] == "adapter_attached"
    assert [row["device"] for row in result["ports"]] == ["COM7"]


def test_uart_subcommands_all_wire_a_func():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    uart.register(sub)
    for cmd, fn in [
        ("list-ports", uart.run_list_ports),
        ("plan", uart.run_plan),
        ("flash", uart.run_flash),
    ]:
        extra = ["--board", "am1-s9"] if cmd in ("plan", "flash") else []
        args = parser.parse_args(["uart", cmd, *extra])
        assert args.func is fn


# ── plan (dry-run, no hardware) ──────────────────────────────────────────────
def test_plan_s9_is_dry_run_ready(capsys):
    rc = uart.run_plan(_ns(board="am1-s9"))
    d = _capture(capsys)
    assert rc == 0
    assert d["state"] == uart.STATE_DRY_RUN_READY
    assert d["plan"]["board_class"] == "zynq_s9"
    # Safety copy must be present.
    assert any("DO NOT CONNECT" in w for w in d["plan"]["wiring"])


def test_plan_amlogic_has_no_uart_path(capsys):
    rc = uart.run_plan(_ns(board="amlogic-s21"))
    d = _capture(capsys)
    assert rc == 0
    assert d["state"] == uart.STATE_BLOCKED
    assert "plan" not in d


def test_plan_requires_board(capsys):
    rc = uart.run_plan(_ns(board=None))
    assert rc == 2


# ── identify (read-only) ─────────────────────────────────────────────────────
def test_identify_board_reports_pinout(capsys):
    rc = uart.run_identify(_ns(board="am3-bb-s19jpro", from_banner=None, port=None))
    d = _capture(capsys)
    assert rc == 0
    assert d["board_class"] == "am335x_bb18"
    assert d["device_contact"] == "none"


def test_identify_from_banner_classifies(tmp_path, capsys):
    banner = tmp_path / "banner.txt"
    banner.write_text("U-Boot 2016.05 AM335x BeagleBone\nHit any key to stop autoboot\n=> ")
    rc = uart.run_identify(_ns(board=None, from_banner=str(banner), port=None))
    d = _capture(capsys)
    assert rc == 0
    assert d["board_class"] == "am335x_bb18"
    assert d["uboot_prompt_seen"] is True


def test_identify_requires_input(capsys):
    rc = uart.run_identify(_ns(board=None, from_banner=None, port=None))
    assert rc == 2


# ── flash gate: fail-closed negative controls ────────────────────────────────
def _flash_ns(**kw):
    base = dict(
        board="am1-s9", firmware=None, target_ip=None,
        restore_verified=False, yes=False, i_am_at_console=False,
        uart_format="json", output_format="json",
    )
    base.update(kw)
    return argparse.Namespace(**base)


def test_flash_no_package_is_blocked(capsys):
    rc = uart.run_flash(_flash_ns())
    d = _capture(capsys)
    assert d["state"] == uart.STATE_BLOCKED
    assert d["execution_state"] == uart.EXEC_NOT_STARTED
    assert rc != 0
    gates = {g["gate"]: g["pass"] for g in d["gates"]}
    assert gates["valid_signature"] is False


def test_flash_unsupported_board_blocked_at_gate0(capsys):
    rc = uart.run_flash(_flash_ns(board="amlogic-s21"))
    d = _capture(capsys)
    assert d["gates"][0]["gate"] == "uart_supported_for_board"
    assert d["gates"][0]["pass"] is False
    assert d["state"] == uart.STATE_BLOCKED


def test_flash_evidence_gap_target_hard_blocked(capsys):
    # Even with an ip supplied, the lab unit evidence-gap target must fail closed.
    rc = uart.run_flash(_flash_ns(target_ip="203.0.113.78"))
    d = _capture(capsys)
    gates = {g["gate"]: g["pass"] for g in d["gates"]}
    assert gates["not_evidence_gap_target"] is False
    assert d["state"] == uart.STATE_BLOCKED


def test_flash_never_reaches_executed_even_with_all_flags(capsys, monkeypatch):
    # Simulate every gate green by faking a signed, board-matching package.
    class _FakePkg:
        signature_status = "signed"

        class manifest:  # noqa: N801
            board_target = "am1-s9"

    monkeypatch.setattr(
        "dcent_toolbox.core.install_package.InstallPackage.load",
        classmethod(lambda cls, path: _FakePkg()),
    )
    rc = uart.run_flash(_flash_ns(
        firmware="pkg.tar", restore_verified=True, yes=True, i_am_at_console=True,
    ))
    d = _capture(capsys)
    assert all(g["pass"] for g in d["gates"])
    # The strongest state is confirmation_required — NEVER executed/flashed.
    assert d["state"] == uart.STATE_CONFIRMATION_REQUIRED
    assert d["execution_state"] == uart.EXEC_NOT_STARTED
    assert d["device_contact"] == "none"
    assert rc == 0


def test_flash_missing_one_flag_stays_blocked(capsys, monkeypatch):
    class _FakePkg:
        signature_status = "signed"

        class manifest:  # noqa: N801
            board_target = "am1-s9"

    monkeypatch.setattr(
        "dcent_toolbox.core.install_package.InstallPackage.load",
        classmethod(lambda cls, path: _FakePkg()),
    )
    # restore_verified missing → blocked.
    rc = uart.run_flash(_flash_ns(
        firmware="pkg.tar", restore_verified=False, yes=True, i_am_at_console=True,
    ))
    d = _capture(capsys)
    assert d["state"] == uart.STATE_BLOCKED
    assert rc != 0


def test_flash_board_mismatch_blocked(capsys, monkeypatch):
    class _FakePkg:
        signature_status = "signed"

        class manifest:  # noqa: N801
            board_target = "am2-s19jpro-zynq"  # wrong board for the request

    monkeypatch.setattr(
        "dcent_toolbox.core.install_package.InstallPackage.load",
        classmethod(lambda cls, path: _FakePkg()),
    )
    rc = uart.run_flash(_flash_ns(
        board="am1-s9", firmware="pkg.tar",
        restore_verified=True, yes=True, i_am_at_console=True,
    ))
    d = _capture(capsys)
    gates = {g["gate"]: g["pass"] for g in d["gates"]}
    assert gates["board_matches_package"] is False
    assert d["state"] == uart.STATE_BLOCKED


def test_flash_unsigned_package_blocked(capsys, monkeypatch):
    class _FakePkg:
        signature_status = "unsigned"

        class manifest:  # noqa: N801
            board_target = "am1-s9"

    monkeypatch.setattr(
        "dcent_toolbox.core.install_package.InstallPackage.load",
        classmethod(lambda cls, path: _FakePkg()),
    )
    rc = uart.run_flash(_flash_ns(
        firmware="pkg.tar", restore_verified=True, yes=True, i_am_at_console=True,
    ))
    d = _capture(capsys)
    gates = {g["gate"]: g["pass"] for g in d["gates"]}
    assert gates["valid_signature"] is False
    assert d["state"] == uart.STATE_BLOCKED


# ── TUI registry entries (read-only, no port) ────────────────────────────────
def test_tui_uart_entries_registered():
    from dcent_toolbox.tui.tools import registry
    r = registry._build_registry()
    assert "uart-list-ports" in r
    assert "uart-plan" in r
    # Both must be read-risk — UART flash is NOT a one-click TUI tool.
    assert r["uart-list-ports"].spec.risk == "read"
    assert r["uart-plan"].spec.risk == "read"


def test_tui_uart_plan_entry_dispatches():
    import asyncio
    from dcent_toolbox.tui.tools.uart_registry import ENTRIES
    res = asyncio.run(ENTRIES[1].handler(targets=[], args={"board": "am1-s9"}))
    assert res.ok is True
    assert res.proof_ladder_state == "dry_run_ready"
    assert res.device_contact == "none"


def test_tui_uart_plan_entry_amlogic_has_no_path():
    import asyncio
    from dcent_toolbox.tui.tools.uart_registry import ENTRIES
    res = asyncio.run(ENTRIES[1].handler(targets=[], args={"board": "amlogic-s21"}))
    assert res.ok is False
    assert res.device_contact == "none"
