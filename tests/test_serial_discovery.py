# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for serial-port discovery (no hardware, no pyserial required)."""

from __future__ import annotations

import pytest

from dcent_toolbox.core import serial_discovery
from dcent_toolbox.core.serial_discovery import (
    SerialPortInfo,
    discover,
    find_uart_adapters,
    identify_dcentral_cable,
    list_serial_ports,
)


class _FakePort:
    """Duck-types serial.tools.list_ports_common.ListPortInfo."""

    def __init__(self, device, vid=None, pid=None, description="", manufacturer=None):
        self.device = device
        self.vid = vid
        self.pid = pid
        self.description = description
        self.hwid = ""
        self.manufacturer = manufacturer
        self.product = None
        self.serial_number = None


def _ports(*ports):
    return lambda: list(ports)


# ── enumeration ──────────────────────────────────────────────────────────────
def test_list_serial_ports_maps_fields():
    fn = _ports(_FakePort("COM5", vid=0x0403, pid=0x6001, description="USB Serial"))
    ports = list_serial_ports(list_ports_fn=fn)
    assert len(ports) == 1
    p = ports[0]
    assert p.device == "COM5"
    assert p.vid_pid == "0403:6001"


def test_list_serial_ports_empty_when_none():
    assert list_serial_ports(list_ports_fn=_ports()) == []


def test_list_serial_ports_never_raises_on_bad_fn():
    def boom():
        raise RuntimeError("enumeration failed")

    assert list_serial_ports(list_ports_fn=boom) == []


# ── D-Central cable identification ───────────────────────────────────────────
def test_ftdi_ft232r_is_the_dcentral_cable():
    p = SerialPortInfo(device="COM5", vid=0x0403, pid=0x6001)
    assert p.is_dcentral_cable is True
    assert identify_dcentral_cable(p) is not None
    assert "D-Central" in p.cable_label()


def test_cp2102_is_compatible_bridge_not_branded():
    p = SerialPortInfo(device="/dev/ttyUSB0", vid=0x10C4, pid=0xEA60)
    assert p.is_usb_uart_bridge is True
    assert p.is_dcentral_cable is False
    # Honest: labelled "compatible", not falsely claimed as the branded cable.
    assert "compatible" in p.cable_label().lower()


def test_non_uart_device_has_no_cable_label():
    p = SerialPortInfo(device="COM1", vid=0x1234, pid=0x5678)
    assert p.is_usb_uart_bridge is False
    assert p.is_dcentral_cable is False
    assert p.cable_label() is None


def test_port_without_vid_pid_is_not_a_cable():
    p = SerialPortInfo(device="/dev/ttyS0")
    assert p.vid_pid is None
    assert p.is_usb_uart_bridge is False
    assert p.cable_label() is None


# ── adapter filtering + ordering ─────────────────────────────────────────────
def test_find_uart_adapters_sorts_branded_first():
    ports = [
        SerialPortInfo("COM3", vid=0x10C4, pid=0xEA60),   # CP2102 (compatible)
        SerialPortInfo("COM1", vid=0x1234, pid=0x0001),   # not a bridge
        SerialPortInfo("COM7", vid=0x0403, pid=0x6001),   # D-Central FTDI
    ]
    adapters = find_uart_adapters(ports)
    assert [a.device for a in adapters] == ["COM7", "COM3"]
    assert adapters[0].is_dcentral_cable is True


# ── discovery result summary ─────────────────────────────────────────────────
def test_discover_reports_dcentral_cable():
    fn = _ports(_FakePort("COM7", vid=0x0403, pid=0x6001))
    result = discover(list_ports_fn=fn)
    assert result.dcentral_cable is not None
    assert "D-Central UART cable on COM7" in result.summary()


def test_discover_reports_compatible_adapter():
    fn = _ports(_FakePort("/dev/ttyUSB0", vid=0x1A86, pid=0x7523))  # CH340
    result = discover(list_ports_fn=fn)
    assert result.dcentral_cable is None
    assert "compatible USB-to-UART adapter" in result.summary()


def test_discover_no_ports_message():
    result = discover(list_ports_fn=_ports())
    assert "No serial ports found" in result.summary()


def test_discover_to_dict_shape():
    fn = _ports(_FakePort("COM7", vid=0x0403, pid=0x6001))
    d = discover(list_ports_fn=fn).to_dict()
    assert d["dcentral_cable_found"] is True
    assert d["adapter_count"] == 1
    assert d["adapters"][0]["device"] == "COM7"


# ── pyserial-absent degradation (the load-bearing clean-degrade path) ────────
def test_pyserial_absent_returns_empty_not_crash(monkeypatch):
    # Force the "pyserial missing" path with no injected fn.
    monkeypatch.setattr(serial_discovery, "pyserial_available", lambda: False)
    assert list_serial_ports() == []
    result = discover()
    assert result.pyserial_available is False
    assert "not installed" in result.summary().lower()
    # An actionable install hint, not a traceback.
    assert "pip install" in result.summary().lower()


def test_wait_for_adapter_uses_initial_inventory_and_tracks_new_attach(monkeypatch):
    clock = 0.0

    def sleep(seconds):
        nonlocal clock
        clock += seconds

    monkeypatch.setattr(serial_discovery, "monotonic", lambda: clock)
    monkeypatch.setattr(serial_discovery, "sleep", sleep)
    existing = _FakePort("COM5", vid=0x0403, pid=0x6001)
    new = _FakePort("COM7", vid=0x10C4, pid=0xEA60)
    non_adapter = _FakePort("COM1")
    inventories = iter(([existing], [existing, non_adapter], [existing, non_adapter, new]))

    attached = serial_discovery.wait_for_new_adapters(2, list_ports_fn=lambda: next(inventories))
    assert [port.device for port in attached] == ["COM7"]
    assert clock == 1.0

    assert serial_discovery.wait_for_new_adapters(1, list_ports_fn=_ports(existing)) == ()
    assert clock == 2.0


def test_wait_for_adapter_requires_a_valid_initial_inventory(monkeypatch):
    def fail():
        raise OSError("enumeration failed")

    monkeypatch.setattr(serial_discovery, "sleep", lambda _: pytest.fail("invalid baseline polled"))
    with pytest.raises(RuntimeError, match="Could not enumerate serial ports"):
        serial_discovery.wait_for_new_adapters(1, list_ports_fn=fail)
