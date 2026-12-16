# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Network utilities — port checking, CIDR/range parsing."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import NoReturn


# Fallback CIDR used everywhere when no local interface can be detected.
# Matches the historical ``dcent scan`` / ``dcent tui`` default so any
# behaviour that depended on it keeps working when autodetect fails.
FALLBACK_CIDR = "192.168.1.0/24"


def local_ipv4() -> str | None:
    """Best-effort local IPv4 of the default-route interface.

    Opens a UDP socket toward a public address (no packet is actually
    sent — UDP ``connect`` only selects the route) and reads back the
    bound source address. Returns ``None`` on any failure (no network,
    loopback-only, sandboxed CI). Never raises.
    """
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # 8.8.8.8 is just a route selector; the socket is never used to
        # send. Any routable address works and no traffic leaves the box.
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
    except Exception:  # noqa: BLE001 — autodetect is best-effort
        ip = None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:  # noqa: BLE001
                pass
    if not ip:
        return None
    # Reject loopback / unspecified — they can't host a miner fleet.
    try:
        addr = ipaddress.IPv4Address(ip)
    except Exception:  # noqa: BLE001
        return None
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local:
        return None
    return str(addr)


def cidr_for_ip(ip: str, prefix: int = 24) -> str:
    """Return the network CIDR (``a.b.c.0/24`` by default) for ``ip``.

    Raises ``ValueError`` on a malformed address so callers can fall back
    to :data:`FALLBACK_CIDR`.
    """
    iface = ipaddress.ip_interface(f"{ip}/{prefix}")
    return str(iface.network)


def local_default_cidr(prefix: int = 24, fallback: str = FALLBACK_CIDR) -> str:
    """Autodetect the local /24 the operator's fleet most likely lives on.

    Resolves the default-route interface IPv4 and returns its ``/24``
    network (e.g. ``203.0.113.0/24``). Falls back to *fallback* when no
    routable interface is found — so the TUI / scanner default is the
    operator's actual subnet instead of the hard-coded ``192.168.1.0/24``
    that can never reach a fleet on a different subnet (TUI-6 / INST-6).
    Never raises.
    """
    ip = local_ipv4()
    if not ip:
        return fallback
    try:
        return cidr_for_ip(ip, prefix)
    except Exception:  # noqa: BLE001
        return fallback


async def check_port(ip: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a TCP port is open on an IP (async)."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout,
        )
        writer.close()
        await writer.wait_closed()
        return True
    except (OSError, asyncio.TimeoutError):
        return False


def check_port_sync(ip: str, port: int, timeout: float = 1.0) -> bool:
    """Check if a TCP port is open (sync version for simple checks)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((ip, port)) == 0
    except (socket.error, OSError):
        return False


def _invalid_target_spec(spec: str) -> NoReturn:
    """Raise the canonical invalid-target-spec ``ValueError``.

    Centralised so the message stays byte-identical everywhere the CLI
    surfaces it (the dispatch handler renders it as a clean ``Error:``
    line, not a traceback).
    """
    raise ValueError(
        f"invalid target spec: {spec!r} — expected an IP, CIDR, or "
        "a.b.c.d-e range"
    )


def parse_network(network: str) -> list[str]:
    """Parse network range: CIDR, range (1.1.1.1-1.1.1.50), or single IP.

    Supports:
        - CIDR: "192.168.1.0/24"
        - Full range: "192.168.1.1-192.168.1.50"
        - Short range: "192.168.1.1-50"
        - Single IP: "192.168.1.100"

    The spec is validated with :mod:`ipaddress` before expansion so a
    bogus target (``999.999.999.999``, ``10.0.0.0/33``, a non-numeric
    octet, …) fails closed with a clean ``ValueError`` instead of being
    silently accepted as a "live" scan target.
    """
    spec = network.strip()
    if "/" in spec:
        _validate_cidr(spec)
        return _parse_cidr(spec)
    elif "-" in spec:
        _validate_range(spec)
        return _parse_range(spec)
    else:
        _validate_single_ip(spec)
        return [spec]


def _validate_single_ip(spec: str) -> None:
    """Validate a single dotted-quad IPv4 address."""
    try:
        ipaddress.IPv4Address(spec)
    except (ipaddress.AddressValueError, ValueError):
        _invalid_target_spec(spec)


def _validate_cidr(spec: str) -> None:
    """Validate a CIDR spec (``a.b.c.d/prefix``, host bits allowed)."""
    try:
        # strict=False so "192.168.1.5/24" (host bits set) is accepted,
        # matching the historical, forgiving _parse_cidr behaviour.
        ipaddress.ip_network(spec, strict=False)
    except (ValueError, TypeError):
        _invalid_target_spec(spec)


def _validate_range(spec: str) -> None:
    """Validate a range spec: both endpoints must be valid IPv4.

    Accepts the full form (``a.b.c.d-e.f.g.h``) and the short form
    (``a.b.c.d-e``, where ``e`` is only the final octet).
    """
    parts = spec.split("-")
    if len(parts) != 2:
        _invalid_target_spec(spec)
    start = parts[0].strip()
    end = parts[1].strip()
    if not start or not end:
        _invalid_target_spec(spec)
    if "." not in end:
        # Short form: reuse the start's first three octets.
        base = start.rsplit(".", 1)[0]
        end_full = f"{base}.{end}"
    else:
        end_full = end
    try:
        ipaddress.IPv4Address(start)
        ipaddress.IPv4Address(end_full)
    except (ipaddress.AddressValueError, ValueError):
        _invalid_target_spec(spec)


def _parse_cidr(cidr: str) -> list[str]:
    """Parse CIDR notation into list of host IPs."""
    base, prefix_len_str = cidr.rsplit("/", 1)
    prefix_len = int(prefix_len_str)
    base_int = _ip_to_int(base)
    mask = (0xFFFFFFFF << (32 - prefix_len)) & 0xFFFFFFFF
    network_addr = base_int & mask
    broadcast = network_addr | (~mask & 0xFFFFFFFF)
    return [_int_to_ip(i) for i in range(network_addr + 1, broadcast)]


def _parse_range(range_str: str) -> list[str]:
    """Parse IP range into list of IPs."""
    parts = range_str.split("-")
    start = parts[0].strip()
    end = parts[1].strip()
    if "." not in end:
        # Short form: 192.168.1.1-50
        base = start.rsplit(".", 1)[0]
        end = f"{base}.{end}"
    start_int = _ip_to_int(start)
    end_int = _ip_to_int(end)
    return [_int_to_ip(i) for i in range(start_int, end_int + 1)]


def _ip_to_int(ip: str) -> int:
    """Convert dotted IP string to integer."""
    parts = [int(x) for x in ip.split(".")]
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]


def _int_to_ip(n: int) -> str:
    """Convert integer to dotted IP string."""
    return f"{(n >> 24) & 0xFF}.{(n >> 16) & 0xFF}.{(n >> 8) & 0xFF}.{n & 0xFF}"


async def scan_ports(ip: str, ports: list[int], timeout: float = 1.0) -> list[int]:
    """Scan multiple ports on a single IP, return list of open ports."""
    tasks = [check_port(ip, port, timeout) for port in ports]
    results = await asyncio.gather(*tasks)
    return [port for port, is_open in zip(ports, results) if is_open]
