# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Serial-port discovery for the UART rescue install path.

The one genuinely new capability behind ``dcent uart``: enumerate the host's
serial ports cross-platform and flag which look like a USB-to-UART adapter (the
D-Central cable, or a compatible FTDI / CP210x / CH340 / PL2303 bridge). Every
richer UART capability — pinouts, U-Boot sequences, the live driver — already
exists in :mod:`dcent_toolbox.locked_install.uboot_console`; this module only
answers "which port is the cable plugged into".

Design rules:

* **Pure + injectable.** :func:`list_serial_ports` takes an optional
  ``list_ports_fn`` so tests enumerate a fake port list and never need hardware
  or pyserial.
* **Degrades cleanly.** When pyserial is absent, enumeration returns an empty
  list plus an actionable install hint — it never raises.
* **Honest labelling.** A recognised bridge chip is labelled
  "compatible with the D-Central UART cable", NOT falsely claimed to *be* the
  branded product. Only a VID/PID in :data:`DCENTRAL_BRANDED_CABLES` is called
  the D-Central cable.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from time import monotonic, sleep
from typing import Callable, Optional

try:
    from dcent_toolbox.locked_install.uboot_console import pyserial_available
except Exception:  # pragma: no cover - allow pure discovery when optional deps absent
    def pyserial_available() -> bool:
        try:
            import serial  # type: ignore  # noqa: F401
            return True
        except ImportError:
            return False


__all__ = [
    "SerialPortInfo",
    "SerialDiscoveryResult",
    "USB_UART_BRIDGES",
    "DCENTRAL_BRANDED_CABLES",
    "PYSERIAL_INSTALL_HINT",
    "list_serial_ports",
    "find_uart_adapters",
    "identify_dcentral_cable",
    "discover",
    "wait_for_new_adapters",
]

PYSERIAL_INSTALL_HINT = (
    "Serial-port discovery needs pyserial. Install it from the source checkout "
    'with:  pip install -e ".[axe]"   (or:  pip install pyserial). '
    "Everything else in the UART plan works without it."
)

# Common USB-to-UART bridge chips (vid, pid) → human name. These are the chips
# inside virtually every "USB-to-TTL serial" cable, including the one D-Central
# ships. Recognising one means "this is a serial adapter", not "this is our
# branded product".
USB_UART_BRIDGES: dict[tuple[int, int], str] = {
    (0x0403, 0x6001): "FTDI FT232R",
    (0x0403, 0x6010): "FTDI FT2232",
    (0x0403, 0x6011): "FTDI FT4232",
    (0x0403, 0x6014): "FTDI FT232H",
    (0x0403, 0x6015): "FTDI FT231X",
    (0x10C4, 0xEA60): "Silicon Labs CP2102/CP210x",
    (0x10C4, 0xEA70): "Silicon Labs CP2105",
    (0x1A86, 0x7523): "WCH CH340",
    (0x1A86, 0x55D4): "WCH CH9102",
    (0x067B, 0x2303): "Prolific PL2303",
}

# The specific cable(s) D-Central sells for UART rescue. Today the D-Central
# cable is an FTDI FT232R at 3.3 V logic (see uboot_console MECHANISM notes), so
# we recognise that VID/PID as the branded cable. If D-Central ships a cable
# with a custom USB descriptor later, add its (vid, pid) here — the honesty
# guard and UI both read this table, so nothing else changes.
DCENTRAL_BRANDED_CABLES: dict[tuple[int, int], str] = {
    (0x0403, 0x6001): "D-Central USB-to-UART cable (FTDI FT232R, 3.3 V)",
}


@dataclass(frozen=True)
class SerialPortInfo:
    """One enumerated serial port (mirrors ``serial.tools.list_ports`` fields)."""

    device: str                         # "COM5" / "/dev/ttyUSB0"
    description: str = ""
    hwid: str = ""
    vid: Optional[int] = None
    pid: Optional[int] = None
    manufacturer: Optional[str] = None
    product: Optional[str] = None
    serial_number: Optional[str] = None

    @property
    def vid_pid(self) -> Optional[str]:
        """``"0403:6001"`` or ``None`` when the port exposes no USB VID/PID."""
        if self.vid is None or self.pid is None:
            return None
        return f"{self.vid:04x}:{self.pid:04x}"

    @property
    def is_usb_uart_bridge(self) -> bool:
        """True when the VID/PID is a recognised USB-to-UART bridge chip."""
        if self.vid is None or self.pid is None:
            return False
        return (self.vid, self.pid) in USB_UART_BRIDGES

    @property
    def is_dcentral_cable(self) -> bool:
        """True only for a VID/PID in :data:`DCENTRAL_BRANDED_CABLES`."""
        if self.vid is None or self.pid is None:
            return False
        return (self.vid, self.pid) in DCENTRAL_BRANDED_CABLES

    def cable_label(self) -> Optional[str]:
        """Plain-language label, honest about branded vs merely-compatible.

        Returns ``None`` when the port is not a serial adapter at all.
        """
        if self.vid is not None and self.pid is not None:
            branded = DCENTRAL_BRANDED_CABLES.get((self.vid, self.pid))
            if branded is not None:
                return branded
            bridge = USB_UART_BRIDGES.get((self.vid, self.pid))
            if bridge is not None:
                return f"{bridge} — compatible with the D-Central UART cable"
        return None

    def to_dict(self) -> dict:
        return {
            "device": self.device,
            "description": self.description,
            "vid_pid": self.vid_pid,
            "is_usb_uart_bridge": self.is_usb_uart_bridge,
            "is_dcentral_cable": self.is_dcentral_cable,
            "cable_label": self.cable_label(),
            "manufacturer": self.manufacturer,
            "product": self.product,
            "serial_number": self.serial_number,
        }


def identify_dcentral_cable(port: SerialPortInfo) -> Optional[str]:
    """Return the branded D-Central cable label for ``port``, or ``None``."""
    return DCENTRAL_BRANDED_CABLES.get((port.vid, port.pid)) if (
        port.vid is not None and port.pid is not None
    ) else None


def _comport_to_info(raw) -> SerialPortInfo:
    """Adapt a ``serial.tools.list_ports_common.ListPortInfo`` to our dataclass."""
    return SerialPortInfo(
        device=getattr(raw, "device", "") or "",
        description=getattr(raw, "description", "") or "",
        hwid=getattr(raw, "hwid", "") or "",
        vid=getattr(raw, "vid", None),
        pid=getattr(raw, "pid", None),
        manufacturer=getattr(raw, "manufacturer", None),
        product=getattr(raw, "product", None),
        serial_number=getattr(raw, "serial_number", None),
    )


def _read_ports(list_ports_fn: Optional[Callable[[], list]]) -> list[SerialPortInfo]:
    if list_ports_fn is None:
        from serial.tools import list_ports  # type: ignore

        list_ports_fn = list_ports.comports
    return [_comport_to_info(port) for port in list_ports_fn()]


def list_serial_ports(list_ports_fn: Optional[Callable[[], list]] = None) -> list[SerialPortInfo]:
    """Enumerate serial ports as :class:`SerialPortInfo`.

    ``list_ports_fn`` (tests inject one) must return an iterable of objects with
    ``device``/``vid``/``pid``/… attributes — the shape ``serial.tools.list_ports
    .comports()`` returns. When it is ``None`` we use pyserial; if pyserial is
    absent we return ``[]`` (callers surface :data:`PYSERIAL_INSTALL_HINT`) —
    this never raises.
    """
    if list_ports_fn is None and not pyserial_available():
        return []
    try:
        return _read_ports(list_ports_fn)
    except Exception:
        return []


def find_uart_adapters(
    ports: Optional[list[SerialPortInfo]] = None,
    *,
    list_ports_fn: Optional[Callable[[], list]] = None,
    sysfs_root: Optional[Path] = None,
) -> list[SerialPortInfo]:
    """Return only the ports that look like a USB-to-UART adapter.

    Branded D-Central cables sort first, then other recognised bridges ordered
    deterministically by USB bus topology and Linux ``bInterfaceNumber``.
    """
    from dcent_toolbox.transport.usb_hardening import parse_usb_topology_key

    if ports is None:
        ports = list_serial_ports(list_ports_fn=list_ports_fn)
    adapters = [p for p in ports if p.is_usb_uart_bridge]
    adapters.sort(
        key=lambda p: (
            not p.is_dcentral_cable,
            parse_usb_topology_key(p, sysfs_root=sysfs_root),
        )
    )
    return adapters


@dataclass(frozen=True)
class SerialDiscoveryResult:
    """Outcome of a discovery pass — plain-language, honest, never a crash."""

    ports: tuple[SerialPortInfo, ...]
    adapters: tuple[SerialPortInfo, ...]
    pyserial_available: bool

    @property
    def dcentral_cable(self) -> Optional[SerialPortInfo]:
        for p in self.adapters:
            if p.is_dcentral_cable:
                return p
        return None

    def summary(self) -> str:
        """A single plain-language line for the installer UI."""
        if not self.pyserial_available:
            return "Serial support is not installed yet — " + PYSERIAL_INSTALL_HINT
        if not self.ports:
            return "No serial ports found. Plug in your USB-to-UART cable and retry."
        cable = self.dcentral_cable
        if cable is not None:
            return f"Found the D-Central UART cable on {cable.device}."
        if self.adapters:
            first = self.adapters[0]
            return (
                f"Found a compatible USB-to-UART adapter on {first.device} "
                f"({first.cable_label()})."
            )
        return (
            f"{len(self.ports)} serial port(s) found, but none look like a "
            "USB-to-UART cable. Check the adapter is plugged in."
        )

    def to_dict(self) -> dict:
        return {
            "pyserial_available": self.pyserial_available,
            "port_count": len(self.ports),
            "adapter_count": len(self.adapters),
            "dcentral_cable_found": self.dcentral_cable is not None,
            "adapters": [p.to_dict() for p in self.adapters],
            "ports": [p.to_dict() for p in self.ports],
            "summary": self.summary(),
        }


def discover(
    list_ports_fn: Optional[Callable[[], list]] = None,
) -> SerialDiscoveryResult:
    """Enumerate ports + adapters in one honest result object."""
    ports = list_serial_ports(list_ports_fn=list_ports_fn)
    adapters = find_uart_adapters(ports)
    return SerialDiscoveryResult(
        ports=tuple(ports),
        adapters=tuple(adapters),
        pyserial_available=pyserial_available(),
    )


def wait_for_new_adapters(
    timeout_s: int, *, list_ports_fn: Optional[Callable[[], list]] = None,
) -> tuple[SerialPortInfo, ...]:
    """Wait for a USB-UART adapter to appear after the initial enumeration."""
    if not 1 <= timeout_s <= 120:
        raise ValueError("Adapter wait must be between 1 and 120 seconds.")
    if list_ports_fn is None and not pyserial_available():
        raise RuntimeError(PYSERIAL_INSTALL_HINT)

    def identity(port: SerialPortInfo) -> tuple:
        return port.device, port.vid, port.pid, port.serial_number

    try:
        previous = {identity(port) for port in _read_ports(list_ports_fn)}
        deadline = monotonic() + timeout_s
        while (remaining := deadline - monotonic()) > 0:
            sleep(min(0.5, remaining))
            ports = _read_ports(list_ports_fn)
            adapters = find_uart_adapters(ports)
            attached = tuple(port for port in adapters if identity(port) not in previous)
            if attached:
                return attached
            previous = {identity(port) for port in ports}
    except Exception as error:
        raise RuntimeError("Could not enumerate serial ports while waiting for an adapter.") from error
    return ()
