# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""I²C bus scan engine — SSH-orchestrated `i2cdetect`.

The standalone `tools/i2c_scanner.py` runs on the miner itself (it needs
`/dev/i2c-N` + smbus). For toolbox usage we run `i2cdetect -y <bus>` over
SSH against a live target and decode the resulting matrix locally using
the canonical Antminer/Bitmain I²C device map sourced from the
standalone tool.

READ-only: every SSH command is a `which`/`ls`/`i2cdetect -y`. No
i2c writes, no PIC commands.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable

from dcent_toolbox.transport.ssh import ssh_command


# ---------------------------------------------------------------------------
# Canonical device map — mirrored from tools/i2c_scanner.py KNOWN_DEVICES
# Keeping a local copy avoids loading the standalone tool just to read a
# constant; the standalone tool stays the authoritative reference and is
# imported lazily by `_authoritative_known_devices()` when callers need a
# verified-match check.
# ---------------------------------------------------------------------------

DEV_TMP75 = "TMP75"
DEV_TMP1075 = "TMP1075"
DEV_EEPROM = "AT24C02"
DEV_PIC_S9 = "PIC16F1704_S9"
DEV_PIC_S19 = "PIC16F1704_S19"
DEV_PSU_APW12 = "APW12_PSU"
DEV_TPS546D24A = "TPS546D24A"
DEV_UNKNOWN = "UNKNOWN"

KNOWN_DEVICES: list[tuple[int, int, str, str]] = [
    (0x48, 0x48, DEV_TMP75, "Temperature Sensor B (HB slot 0)"),
    (0x49, 0x49, DEV_TMP75, "Temperature Sensor B (HB slot 1)"),
    (0x4A, 0x4A, DEV_TMP75, "Temperature Sensor B (HB slot 2)"),
    (0x4B, 0x4B, DEV_TMP75, "Temperature Sensor B (HB slot 3 / spare)"),
    (0x4C, 0x4C, DEV_TMP75, "Temperature Sensor A (HB slot 0)"),
    (0x4D, 0x4D, DEV_TMP75, "Temperature Sensor A (HB slot 1)"),
    (0x4E, 0x4E, DEV_TMP75, "Temperature Sensor A (HB slot 2)"),
    (0x4F, 0x4F, DEV_TMP75, "Temperature Sensor A (HB slot 3 / spare)"),
    (0x55, 0x55, DEV_PIC_S9, "PIC Voltage Controller (HB slot 0 / S9 Chain 6)"),
    (0x56, 0x56, DEV_PIC_S9, "PIC Voltage Controller (HB slot 1 / S9 Chain 7)"),
    (0x57, 0x57, DEV_PIC_S9, "PIC Voltage Controller (HB slot 2 / S9 Chain 8)"),
    (0x50, 0x50, DEV_EEPROM, "EEPROM (HB identity, if present)"),
    (0x51, 0x51, DEV_EEPROM, "EEPROM (HB identity, if present)"),
    (0x52, 0x52, DEV_EEPROM, "EEPROM (HB identity, if present)"),
    (0x53, 0x53, DEV_EEPROM, "EEPROM (HB identity, if present)"),
    (0x54, 0x54, DEV_EEPROM, "EEPROM (HB identity, if present)"),
    (0x10, 0x10, DEV_PSU_APW12, "APW12 PSU (PMBus, /dev/i2c-1)"),
    (0x58, 0x58, DEV_PSU_APW12, "APW12 PSU (PMBus, alternate addr)"),
    (0x24, 0x24, DEV_TPS546D24A, "TPS546D24A Voltage Regulator"),
    (0x25, 0x25, DEV_TPS546D24A, "TPS546D24A Voltage Regulator"),
    (0x26, 0x26, DEV_TPS546D24A, "TPS546D24A Voltage Regulator"),
    (0x60, 0x60, DEV_PIC_S19, "PIC Voltage Controller (HB slot 0 / S19)"),
    (0x61, 0x61, DEV_PIC_S19, "PIC Voltage Controller (HB slot 1 / S19)"),
    (0x62, 0x62, DEV_PIC_S19, "PIC Voltage Controller (HB slot 2 / S19)"),
    (0x63, 0x63, DEV_PIC_S19, "PIC Voltage Controller (HB slot 3 / S19)"),
]


def identify_device(addr: int) -> tuple[str, str]:
    """Return (device_type, description) for a 7-bit I²C address."""
    for low, high, dev_type, desc in KNOWN_DEVICES:
        if low <= addr <= high:
            return dev_type, desc
    return DEV_UNKNOWN, f"Unknown device at 0x{addr:02X}"


# ---------------------------------------------------------------------------
# i2cdetect output parser
# ---------------------------------------------------------------------------


_I2CDETECT_ROW_RE = re.compile(r"^([0-9a-fA-F]{2}):\s*(.*)$")


def parse_i2cdetect_output(text: str) -> list[int]:
    """Parse `i2cdetect -y N` output into a sorted list of 7-bit addresses.

    `i2cdetect` prints lines like:

        00:          -- -- -- -- -- -- -- -- -- -- -- -- --
        10: 10 -- -- -- -- -- -- -- -- -- -- -- -- -- -- --
        20: -- -- -- -- -- -- -- -- 28 -- -- -- -- -- UU --

    Each two-hex token is `XX` (responded), `--` (no device), or `UU`
    (driver-claimed; also treated as "device present"). The row's leading
    `NN:` is the high nibble of the address, columns provide the low nibble.
    """
    addrs: set[int] = set()
    for line in text.splitlines():
        line = line.rstrip()
        m = _I2CDETECT_ROW_RE.match(line)
        if not m:
            continue
        row_hi = int(m.group(1), 16)
        rest = m.group(2)
        # tokens are 2-char fields, separated by whitespace
        tokens = rest.split()
        for col, tok in enumerate(tokens):
            tok = tok.strip()
            if tok in {"--", ""}:
                continue
            # tok is either two hex digits matching (row_hi + col) or "UU"
            addr = row_hi + col
            if tok.upper() == "UU":
                addrs.add(addr)
                continue
            try:
                hex_val = int(tok, 16)
            except ValueError:
                continue
            if hex_val == addr:
                addrs.add(addr)
    return sorted(addrs)


# ---------------------------------------------------------------------------
# SSH orchestration
# ---------------------------------------------------------------------------


# Type alias for the SSH invoker — lets tests inject a fake.
SshInvoker = Callable[[str, str, str, str, float], Awaitable["str | None"]]


@dataclass
class I2CDeviceHit:
    bus: int
    addr: int
    addr_hex: str
    device_type: str
    description: str


@dataclass
class I2CBusResult:
    bus: int
    addresses: list[int]
    detect_output: str
    devices: list[I2CDeviceHit] = field(default_factory=list)
    error: str | None = None


@dataclass
class I2CScanResult:
    target: str
    user: str
    buses_scanned: list[int]
    buses_present: list[int]
    buses: dict[int, I2CBusResult]
    raw_detect_path_check: str | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "user": self.user,
            "buses_scanned": list(self.buses_scanned),
            "buses_present": list(self.buses_present),
            "buses": {
                str(b): {
                    "bus": r.bus,
                    "addresses": [f"0x{a:02X}" for a in r.addresses],
                    "devices": [
                        {
                            "addr": h.addr,
                            "addr_hex": h.addr_hex,
                            "device_type": h.device_type,
                            "description": h.description,
                        }
                        for h in r.devices
                    ],
                    "error": r.error,
                }
                for b, r in self.buses.items()
            },
            "notes": list(self.notes),
        }


async def scan_target(
    ip: str,
    *,
    user: str = "root",
    password: str = "",
    buses: Iterable[int] | None = None,
    timeout: float = 10.0,
    ssh: SshInvoker | None = None,
) -> I2CScanResult:
    """Run `i2cdetect -y <bus>` over SSH and decode the matrix.

    Args:
        ip: target miner IP.
        user/password: SSH credentials (use empty password for key auth
            via existing keychain / ssh-agent paths).
        buses: bus numbers to scan; defaults to 0..7 inclusive.
        timeout: per-SSH-command timeout in seconds.
        ssh: optional SSH invoker (for tests). Defaults to
            `dcent_toolbox.transport.ssh.ssh_command`.

    Returns:
        I2CScanResult — every bus is in `.buses` even on failure;
        absent or errored buses surface in `.notes` and per-bus `.error`.
    """
    invoker = ssh or ssh_command
    bus_list = list(buses) if buses is not None else list(range(0, 8))

    notes: list[str] = []
    bus_map: dict[int, I2CBusResult] = {}

    # First, sanity-check that i2cdetect is on the target.
    probe_cmd = "command -v i2cdetect 2>/dev/null || which i2cdetect 2>/dev/null"
    probe_out = await invoker(ip, user, password, probe_cmd, timeout)
    detect_path: str | None = None
    if probe_out is None:
        notes.append("i2cdetect presence check failed (transport error)")
    else:
        probe_clean = probe_out.strip()
        if probe_clean:
            detect_path = probe_clean
        else:
            notes.append(
                "i2cdetect not found in PATH on target — most Antminer "
                "stock images carry it in /usr/sbin; consider running "
                "with PATH including /usr/sbin"
            )

    for bus in bus_list:
        out = await invoker(
            ip,
            user,
            password,
            (
                "PATH=$PATH:/usr/sbin:/sbin i2cdetect -y "
                f"{bus} 2>&1 || true"
            ),
            timeout,
        )
        if out is None:
            bus_map[bus] = I2CBusResult(
                bus=bus,
                addresses=[],
                detect_output="",
                devices=[],
                error="ssh command failed",
            )
            continue
        # i2cdetect returns non-zero (and a "Could not open file" error) when
        # the bus does not exist on the target — capture that distinct state.
        err = None
        lower = out.lower()
        if "could not open" in lower or "no such" in lower:
            err = out.strip().splitlines()[0] if out.strip() else "bus unavailable"
            bus_map[bus] = I2CBusResult(
                bus=bus,
                addresses=[],
                detect_output=out,
                devices=[],
                error=err,
            )
            continue
        addrs = parse_i2cdetect_output(out)
        devices = []
        for a in addrs:
            dev_type, desc = identify_device(a)
            devices.append(
                I2CDeviceHit(
                    bus=bus,
                    addr=a,
                    addr_hex=f"0x{a:02X}",
                    device_type=dev_type,
                    description=desc,
                )
            )
        bus_map[bus] = I2CBusResult(
            bus=bus,
            addresses=addrs,
            detect_output=out,
            devices=devices,
            error=None,
        )

    buses_present = sorted(
        b for b, r in bus_map.items() if r.error is None and r.addresses
    )

    return I2CScanResult(
        target=ip,
        user=user,
        buses_scanned=bus_list,
        buses_present=buses_present,
        buses=bus_map,
        raw_detect_path_check=detect_path,
        notes=notes,
    )


def scan_target_sync(
    ip: str,
    *,
    user: str = "root",
    password: str = "",
    buses: Iterable[int] | None = None,
    timeout: float = 10.0,
    ssh: SshInvoker | None = None,
) -> I2CScanResult:
    """Synchronous wrapper around :func:`scan_target`."""
    return asyncio.run(
        scan_target(
            ip,
            user=user,
            password=password,
            buses=buses,
            timeout=timeout,
            ssh=ssh,
        )
    )
