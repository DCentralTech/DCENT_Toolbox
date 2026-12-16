# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""IP Reporter listener — catch a control board's "IP Report" button.

Most ASIC miners ship a physical **IP Report** button. Pressing it makes the
firmware UDP-broadcast a small datagram to a vendor-specific destination port.
A desktop "IP Reporter" tool listens for these and shows the unit's MAC + IP —
handy when you don't know a freshly-racked miner's address and don't want to
scan a whole subnet.

This module is the headless, multi-vendor equivalent. It binds every enabled
vendor port and parses the payload per that port's wire format. The datagram's
**source address is the miner's IP** (authoritative), so we always surface that
directly and parse the payload best-effort for the richer fields (MAC / model /
firmware / serial).

Ports understood (see :data:`PORT_VENDORS`):

======  ============  ================================================
 Port    Vendor        Payload
======  ============  ================================================
 14235   bitmain       ``"<ip>,<mac>"`` **or** ``"<model>,<ip>,<mac>"``
                       (also VolcMiner / Hammer, same wire format)
 14237   dcent         DCENT_OS extended JSON (model/hostname/ip/mac/fw)
 11503   iceriver      ``"addr:<ip>"``
 8888    whatsminer    ``"IP:<ip>MAC:<mac>"``
 1314    goldshell     JSON ``{version,ip,dhcp,model,ctrlsn,mac,...}``
 18650   sealminer     **zlib-compressed** (magic ``78 9c``) JSON list
 9999    elphapex      ``"DG_IPREPORT_ONLY"`` (IP from datagram source)
 12345   auradine      JSON ``{command,SerialNo,ip,mac,model,version,...}``
 54321   ipollo        ``"IP Addr:[<ip>] ... MAC Addr:[<mac>]"``
 42069   hivegpu       ``"HiveOS <ip>"``
======  ============  ================================================

Vendor wire-format facts were reverse-engineered from ``bitcap-ipr`` (GPL-3.0,
Matthew Wertman); this is a clean stdlib-asyncio reimplementation (no Qt).

Pure-stdlib, listen-only (never contacts a miner), Windows + Linux.
"""

from __future__ import annotations

import asyncio
import json
import re
import socket
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Awaitable, Callable, Optional

# Canonical Bitmain IP-report UDP port + the DCENT_OS extended JSON port.
IP_REPORT_PORT = 14235
DCENT_EXTENDED_PORT = 14237
DEFAULT_PORTS = (IP_REPORT_PORT, DCENT_EXTENDED_PORT)

# UDP dest port -> canonical vendor key. One vendor per port; several physical
# brands share 14235 (Bitmain/VolcMiner/Hammer all speak the "common" format).
PORT_VENDORS: dict[int, str] = {
    IP_REPORT_PORT: "bitmain",
    DCENT_EXTENDED_PORT: "dcent",
    11503: "iceriver",
    8888: "whatsminer",
    1314: "goldshell",
    18650: "sealminer",
    9999: "elphapex",
    12345: "auradine",
    54321: "ipollo",
    42069: "hivegpu",
}

# Vendor name (incl. aliases) -> UDP dest port. Drives the CLI --vendors flag.
VENDOR_PORTS: dict[str, int] = {
    "bitmain": IP_REPORT_PORT,
    "antminer": IP_REPORT_PORT,
    "volcminer": IP_REPORT_PORT,
    "hammer": IP_REPORT_PORT,
    "common": IP_REPORT_PORT,
    "dcent": DCENT_EXTENDED_PORT,
    "dcentos": DCENT_EXTENDED_PORT,
    "iceriver": 11503,
    "whatsminer": 8888,
    "goldshell": 1314,
    "sealminer": 18650,
    "elphapex": 9999,
    "auradine": 12345,
    "ipollo": 54321,
    "hivegpu": 42069,
}

# All known vendor ports (deduped, stable order) — the target of --all.
ALL_VENDOR_PORTS: tuple[int, ...] = tuple(PORT_VENDORS.keys())

# zlib "default compression" 2-byte magic Sealminer prefixes its payload with.
_ZLIB_MAGIC = b"\x78\x9c"

_MAC_RE = re.compile(rb"([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})")
_IPV4_RE = re.compile(rb"(\d{1,3}(?:\.\d{1,3}){3})")
# iPollo: "IP Addr:[203.0.113.5] ... MAC Addr:[AA:BB:CC:DD:EE:FF]"
_IPOLLO_RE = re.compile(
    r"IP\s*Addr:\s*\[\s*(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s*\]"
    r".*?MAC\s*Addr:\s*\[\s*(?P<mac>[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\s*\]",
    re.DOTALL,
)


@dataclass
class IpReport:
    """One IP-report broadcast caught on the wire."""

    ip: str
    mac: Optional[str] = None
    model: Optional[str] = None
    hostname: Optional[str] = None
    firmware: Optional[str] = None
    serial: Optional[str] = None
    vendor: Optional[str] = None
    source: str = "bitmain"  # legacy label; == vendor for the new ports
    raw: bytes = b""
    received_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "model": self.model,
            "hostname": self.hostname,
            "firmware": self.firmware,
            "serial": self.serial,
            "vendor": self.vendor or self.source,
            "source": self.source,
            "raw": self.raw.decode("latin-1", "replace"),
            "received_at": self.received_at,
        }


def _norm_mac(value: str) -> str:
    return value.replace("-", ":").lower()


def parse_mac(payload: bytes) -> Optional[str]:
    """Best-effort MAC extraction from an IP-report payload (or None)."""
    m = _MAC_RE.search(payload or b"")
    if not m:
        return None
    return _norm_mac(m.group(1).decode("ascii", "replace"))


def parse_payload_ip(payload: bytes) -> Optional[str]:
    """Extract an in-band dotted-quad from the payload, if present."""
    m = _IPV4_RE.search(payload or b"")
    return m.group(1).decode("ascii", "replace") if m else None


# --------------------------------------------------------------------------- #
# Per-vendor payload parsers. Each mutates ``report`` in place; the source IP
# is already authoritative for ``report.ip`` so parsers only enrich fields.
# --------------------------------------------------------------------------- #


def _apply_json_obj(report: IpReport, obj: dict, *, source: str) -> None:
    """Fill an IpReport from a decoded JSON dict (case-tolerant keys)."""
    # Build a lower-cased view so vendor JSON casing differences don't matter.
    low = {str(k).lower(): v for k, v in obj.items()}

    report.source = source
    report.vendor = report.vendor or source

    def pick(*keys):
        for k in keys:
            v = low.get(k)
            if isinstance(v, str) and v:
                return v
        return None

    report.model = pick("model", "type", "miner_type", "minertype") or report.model
    report.hostname = pick("hostname", "host") or report.hostname
    report.firmware = (
        pick("firmware", "version", "fw", "fw_version") or report.firmware
    )
    report.serial = (
        pick("serialno", "serial", "boxsn", "sn", "mainboardsn") or report.serial
    )
    mac = pick("mac")
    if mac:
        report.mac = _norm_mac(mac)
    ip = pick("ip", "ipv4")
    # Source IP stays authoritative; only backfill if we somehow lack one.
    if ip and not report.ip:
        report.ip = ip


def _parse_bitmain_or_dcent(report: IpReport, src_ip: str, data: bytes) -> None:
    """Ports 14235 / 14237: DCENT extended JSON, or the Bitmain "common" CSV.

    Accepts BOTH ``"<ip>,<mac>"`` (2-field, the true "common" format) and
    ``"<model>,<ip>,<mac>"`` (3-field, what stock ``/usr/bin/ipreport`` and
    DCENT_OS emit). Source IP is authoritative for ``ip`` either way.
    """
    text = (data or b"").decode("utf-8", "replace").strip().rstrip("\x00").strip()

    if text.startswith("{"):
        try:
            obj = json.loads(text)
        except (ValueError, TypeError):
            obj = None
        if isinstance(obj, dict):
            _apply_json_obj(report, obj, source="dcent")
            return

    if "," in text:
        parts = [p.strip() for p in text.split(",")]
        parts = [p for p in parts if p != ""]
        report.source = "bitmain"
        report.vendor = report.vendor or "bitmain"
        if len(parts) >= 3:
            # "<model>,<ip>,<mac>"
            report.model = parts[0] or report.model
            if not report.mac:
                report.mac = parse_mac(parts[-1].encode())
        elif len(parts) == 2:
            # "<ip>,<mac>" — the canonical 2-field common format.
            if not report.mac:
                report.mac = parse_mac(parts[1].encode())


def _parse_iceriver(report: IpReport, src_ip: str, data: bytes) -> None:
    """Port 11503: ``"addr:<ip>"`` (no MAC in payload)."""
    report.source = report.vendor = "iceriver"


def _parse_whatsminer(report: IpReport, src_ip: str, data: bytes) -> None:
    """Port 8888: ``"IP:<ip>MAC:<mac>"``."""
    report.source = report.vendor = "whatsminer"
    text = (data or b"").decode("utf-8", "replace")
    m = re.search(
        r"MAC:\s*([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})", text
    )
    if m:
        report.mac = _norm_mac(m.group(1))
    elif not report.mac:
        report.mac = parse_mac(data)


def _parse_elphapex(report: IpReport, src_ip: str, data: bytes) -> None:
    """Port 9999: ``"DG_IPREPORT_ONLY"`` — IP comes from the datagram source."""
    report.source = report.vendor = "elphapex"
    # No MAC / IP in the payload; the authoritative source IP is already set.


def _parse_hivegpu(report: IpReport, src_ip: str, data: bytes) -> None:
    """Port 42069: ``"HiveOS <ip>"`` (no MAC)."""
    report.source = report.vendor = "hivegpu"


def _parse_ipollo(report: IpReport, src_ip: str, data: bytes) -> None:
    """Port 54321: ``"IP Addr:[<ip>] ... MAC Addr:[<mac>]"``."""
    report.source = report.vendor = "ipollo"
    text = (data or b"").decode("utf-8", "replace")
    m = _IPOLLO_RE.search(text)
    if m:
        report.mac = _norm_mac(m.group("mac"))
    elif not report.mac:
        report.mac = parse_mac(data)


def _parse_goldshell(report: IpReport, src_ip: str, data: bytes) -> None:
    """Port 1314: a JSON object with ip/mac/model/boxsn/..."""
    report.source = report.vendor = "goldshell"
    text = (data or b"").decode("utf-8", "replace").strip().rstrip("\x00").strip()
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return
    if isinstance(obj, dict):
        _apply_json_obj(report, obj, source="goldshell")


def _parse_auradine(report: IpReport, src_ip: str, data: bytes) -> None:
    """Port 12345: JSON ``{command,SerialNo,ip,mac,model,version,hostname,...}``."""
    report.source = report.vendor = "auradine"
    text = (data or b"").decode("utf-8", "replace").strip().rstrip("\x00").strip()
    try:
        obj = json.loads(text)
    except (ValueError, TypeError):
        return
    if isinstance(obj, dict):
        _apply_json_obj(report, obj, source="auradine")


def _decompress_sealminer(data: bytes) -> Optional[list]:
    """Sealminer: zlib-decompress from the ``78 9c`` magic, then repair to JSON.

    The wire payload is a run of concatenated JSON objects separated by NULs.
    Faithful to ``bitcap-ipr``: strip NULs, insert commas between ``}{``, wrap
    the whole thing in ``[ ]`` and decode as a list.
    """
    if not data:
        return None
    idx = data.find(_ZLIB_MAGIC)
    if idx < 0:
        return None
    try:
        out = zlib.decompress(data[idx:])
    except zlib.error:
        # Some captures carry a headerless deflate stream; try raw inflate.
        try:
            out = zlib.decompressobj(-zlib.MAX_WBITS).decompress(data[idx + 2:])
        except zlib.error:
            return None
    out = out.replace(b"\x00", b"")
    out = out.replace(b"}{", b"}, {")
    out = b"[" + out + b"]"
    try:
        obj = json.loads(out.decode("utf-8", "replace"))
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, list) else None


def _parse_sealminer(report: IpReport, src_ip: str, data: bytes) -> None:
    """Port 18650: zlib-compressed JSON list → MAC / Type / Firmware / serial."""
    report.source = report.vendor = "sealminer"
    items = _decompress_sealminer(data)
    if not items:
        return
    # The MinerInfo object is the one carrying "MAC"/"Type" (idx 1 in practice,
    # but scan defensively so a shifted list still parses).
    info = None
    for item in items:
        if isinstance(item, dict) and any(
            k.upper() == "MAC" for k in item.keys()
        ):
            info = item
            break
    if info is None:
        return
    low = {str(k).lower(): v for k, v in info.items()}
    mac = low.get("mac")
    if isinstance(mac, str) and mac:
        report.mac = _norm_mac(mac)
    for key, attr in (
        ("type", "model"),
        ("firmware", "firmware"),
        ("mainboardsn", "serial"),
    ):
        val = low.get(key)
        if isinstance(val, str) and val:
            setattr(report, attr, val)


_VENDOR_PARSERS: dict[str, Callable[[IpReport, str, bytes], None]] = {
    "bitmain": _parse_bitmain_or_dcent,
    "dcent": _parse_bitmain_or_dcent,
    "iceriver": _parse_iceriver,
    "whatsminer": _parse_whatsminer,
    "goldshell": _parse_goldshell,
    "sealminer": _parse_sealminer,
    "elphapex": _parse_elphapex,
    "auradine": _parse_auradine,
    "ipollo": _parse_ipollo,
    "hivegpu": _parse_hivegpu,
}


def parse_report(src_ip: str, data: bytes, *, port: int = IP_REPORT_PORT) -> IpReport:
    """Build an :class:`IpReport` from a datagram received on *port*.

    Dispatches on the bound port's vendor (see :data:`PORT_VENDORS`). Unknown
    ports fall back to the Bitmain/DCENT auto-detect (JSON or CSV). The source
    IP is always authoritative for ``ip``; payload fields fill the rest.
    """
    report = IpReport(ip=src_ip, raw=data, mac=parse_mac(data))
    vendor = PORT_VENDORS.get(port)
    parser = _VENDOR_PARSERS.get(vendor) if vendor else None
    if parser is None:
        # Unrecognised port: best-effort, keeps historical behaviour.
        _parse_bitmain_or_dcent(report, src_ip, data)
    else:
        parser(report, src_ip, data)
    return report


class _ReportProtocol(asyncio.DatagramProtocol):
    def __init__(self, sink: Callable[[str, bytes], None]) -> None:
        self._sink = sink

    def datagram_received(self, data: bytes, addr) -> None:  # noqa: ANN001
        try:
            src_ip = addr[0]
        except Exception:  # noqa: BLE001
            return
        self._sink(src_ip, data)


def _make_listen_socket(port: int) -> socket.socket:
    """A broadcast-capable, address-reusable UDP socket bound to *port*."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    except OSError:
        pass
    sock.bind(("", port))
    sock.setblocking(False)
    return sock


async def listen_for_ip_reports(
    duration_s: float = 60.0,
    *,
    port: Optional[int] = None,
    ports: Optional[tuple[int, ...]] = None,
    on_report: Optional[Callable[[IpReport], Optional[Awaitable[None]]]] = None,
    dedupe: bool = True,
) -> list[IpReport]:
    """Listen for IP-report broadcasts for *duration_s* seconds.

    Binds every port in *ports* (defaults to both 14235 + 14237). For
    back-compat a single *port* may be passed instead. **Per-port bind failure
    is non-fatal** — a busy/denied port is skipped and the others still bind;
    only if *no* port binds is :class:`OSError` raised. Each unique miner (by
    source IP) is reported once when *dedupe* is True. *on_report* is invoked as
    reports arrive (sync or async). Returns reports in arrival order.

    Listen-only: never sends a packet to a miner.
    """
    if ports is None:
        ports = (port,) if port is not None else DEFAULT_PORTS
    # De-dupe ports (several vendors can map to the same port) but keep order.
    ports = tuple(dict.fromkeys(ports))

    loop = asyncio.get_running_loop()
    collected: list[IpReport] = []
    seen: set[str] = set()
    pending: list[asyncio.Task] = []

    def _make_sink(bound_port: int):
        def _sink(src_ip: str, data: bytes) -> None:
            if dedupe and src_ip in seen:
                return
            seen.add(src_ip)
            report = parse_report(src_ip, data, port=bound_port)
            collected.append(report)
            if on_report is not None:
                try:
                    result = on_report(report)
                    if asyncio.iscoroutine(result):
                        pending.append(loop.create_task(result))
                except Exception:  # noqa: BLE001 — a sink error must not kill the listener
                    pass
        return _sink

    transports = []
    try:
        for bound_port in ports:
            try:
                sock = _make_listen_socket(bound_port)
            except OSError:
                # One port busy/denied shouldn't kill the other listeners.
                continue
            transport, _ = await loop.create_datagram_endpoint(
                lambda p=bound_port: _ReportProtocol(_make_sink(p)),
                sock=sock,
            )
            transports.append(transport)
        if not transports:
            raise OSError(
                f"could not bind any IP-report port ({', '.join(map(str, ports))})"
            )
        await asyncio.sleep(max(0.0, duration_s))
    finally:
        for transport in transports:
            transport.close()
        for task in pending:
            if not task.done():
                task.cancel()
    return collected


def resolve_vendor_ports(
    vendors: Optional[str] = None,
    *,
    all_vendors: bool = False,
    port: Optional[int] = None,
) -> tuple[int, ...]:
    """Resolve CLI vendor selection to a tuple of UDP ports to bind.

    Precedence: ``all_vendors`` → every known port; else *vendors* (a
    comma-separated list of vendor names and/or raw port numbers); else a
    single explicit *port*; else the default Bitmain + DCENT pair.

    Raises :class:`ValueError` naming any unknown vendor token.
    """
    if all_vendors:
        return ALL_VENDOR_PORTS
    if vendors:
        out: list[int] = []
        unknown: list[str] = []
        for tok in vendors.split(","):
            tok = tok.strip().lower()
            if not tok:
                continue
            if tok.isdigit():
                out.append(int(tok))
            elif tok in VENDOR_PORTS:
                out.append(VENDOR_PORTS[tok])
            else:
                unknown.append(tok)
        if unknown:
            known = ", ".join(sorted(set(VENDOR_PORTS)))
            raise ValueError(
                f"unknown vendor(s): {', '.join(unknown)} (known: {known})"
            )
        if out:
            return tuple(dict.fromkeys(out))
    if port is not None:
        return (port,)
    return DEFAULT_PORTS
