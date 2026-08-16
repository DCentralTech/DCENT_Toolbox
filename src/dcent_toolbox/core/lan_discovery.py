# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CIDR-free LAN discovery: ARP/neighbour cache + UDP IP-report.

Discover does not require the operator to know a subnet. ARP is a local
cache read. UDP IP-report is listen-only. A MAC or marketing model is a
hint, never a control-board identity. S19k Pro is not S21.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

from dcent_toolbox.core.ip_reporter import parse_report


DISCOVERY_SOURCE_ARP = "arp"
DISCOVERY_SOURCE_UDP = "udp-ipreport"
DISCOVERY_SOURCE_PRESENCE = "presence-probe"

_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_MAC = re.compile(
    r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b"
)

# 24-bit prefixes that appear in this repo. Hint only — never board_target.
_HELD_MAC_VENDOR_PREFIXES: tuple[tuple[str, str], ...] = (
    ("00:0a:35", "xilinx"),
    ("32:30:41", "bitmain"),
)


def vendor_hint_from_mac(mac: str) -> str:
    """Return a vendor hint from a held MAC prefix, or empty.

    A hint is not a control-board identity and does not unique-pick S19k/S21.
    """

    norm = _norm_mac(mac)
    if not norm:
        return ""
    prefix = norm[:8]
    for held, vendor in _HELD_MAC_VENDOR_PREFIXES:
        if prefix == held:
            return vendor
    return ""


def _usable_ipv4(text: str) -> str:
    try:
        addr = ipaddress.IPv4Address(text)
    except (ipaddress.AddressValueError, ValueError):
        return ""
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return ""
    if str(addr) == "255.255.255.255":
        return ""
    return str(addr)


def _norm_mac(text: str) -> str:
    hexes = re.sub(r"[^0-9a-fA-F]", "", text or "").lower()
    if len(hexes) != 12:
        return ""
    return ":".join(hexes[i : i + 2] for i in range(0, 12, 2))


@dataclass(frozen=True)
class DiscoveryCandidate:
    """One LAN presence hint. Not an install identity."""

    ip: str
    mac: str = ""
    model: str = ""
    source: str = DISCOVERY_SOURCE_ARP
    vendor_hint: str = ""
    identity_status: str = "incomplete"
    board_target: str = ""
    confirmed_miner: bool = False
    stale: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "mac": self.mac,
            "model": self.model,
            "source": self.source,
            "vendor_hint": self.vendor_hint,
            "identity_status": "incomplete",
            "board_target": "",
            "confirmed_miner": False,
            "stale": self.stale,
        }


@dataclass(frozen=True)
class LanDiscoveryResult:
    candidates: tuple[DiscoveryCandidate, ...]
    sources: tuple[str, ...]
    cidr_required: bool
    reason: str

    def ips(self) -> tuple[str, ...]:
        seen: list[str] = []
        have: set[str] = set()
        for item in self.candidates:
            if item.stale:
                continue
            if item.ip and item.ip not in have:
                have.add(item.ip)
                seen.append(item.ip)
        return tuple(seen)

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidates": [item.to_dict() for item in self.candidates],
            "sources": list(self.sources),
            "cidr_required": self.cidr_required,
            "reason": self.reason,
            "ips": list(self.ips()),
        }


def parse_arp_table(text: str) -> tuple[DiscoveryCandidate, ...]:
    """Parse ``arp -a`` / ``ip neigh`` / ``arp -n`` text. No subprocess."""

    found: list[DiscoveryCandidate] = []
    seen: set[str] = set()
    for raw in (text or "").splitlines():
        stripped = raw.strip()
        if stripped.lower().startswith("interface:"):
            continue
        ip_match = _IPV4.search(stripped)
        if not ip_match:
            continue
        ip = _usable_ipv4(ip_match.group(1))
        if not ip or ip in seen:
            continue
        mac_match = _MAC.search(raw)
        mac = _norm_mac(mac_match.group(1)) if mac_match else ""
        upper = stripped.upper()
        stale = (not mac) or ("FAILED" in upper) or ("INCOMPLETE" in upper)
        seen.add(ip)
        found.append(
            DiscoveryCandidate(
                ip=ip,
                mac=mac,
                source=DISCOVERY_SOURCE_ARP,
                vendor_hint=vendor_hint_from_mac(mac),
                identity_status="incomplete",
                stale=stale,
            )
        )
    return tuple(found)


def read_arp_table_text(
    runner: Optional[Callable[[list[str]], str]] = None,
) -> str:
    """Best-effort ARP/neighbour text. Empty on any failure."""

    def _default(argv: list[str]) -> str:
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, timeout=5.0
            )
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return ""
        return ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()

    run = runner or _default
    for argv in (["arp", "-a"], ["ip", "neigh"], ["arp", "-n"]):
        text = run(argv)
        if text:
            return text
    return ""


def candidate_from_udp_datagram(
    src_ip: str,
    payload: bytes,
    *,
    port: int = 14235,
) -> DiscoveryCandidate | None:
    """Listen-only UDP IP-report → candidate. Payload model is not a board."""

    ip = _usable_ipv4(src_ip)
    if not ip:
        return None
    report = parse_report(ip, payload or b"", port=port)
    model = (report.model or "").strip()
    return DiscoveryCandidate(
        ip=report.ip or ip,
        mac=_norm_mac(report.mac or ""),
        model=model,
        source=DISCOVERY_SOURCE_UDP,
        vendor_hint=(report.vendor or "").strip(),
        identity_status="incomplete",
        board_target="",
        confirmed_miner=False,
    )


def presence_probe_targets(cidr: str) -> tuple[str, ...]:
    """Host list for a cheap port-80 presence probe. Not an identify scan."""

    from dcent_toolbox.utils.network import parse_network

    spec = (cidr or "").strip()
    if not spec:
        return ()
    try:
        return tuple(
            ip
            for ip in parse_network(spec)
            if _usable_ipv4(ip)
        )
    except ValueError:
        return ()


def discover_without_cidr(
    *,
    arp_text: str | None = None,
    datagrams: Iterable[tuple[str, bytes, int]] = (),
    arp_runner: Optional[Callable[[list[str]], str]] = None,
    read_arp: bool = True,
    presence_hits: Iterable[str] = (),
) -> LanDiscoveryResult:
    """Collect ARP + UDP + optional presence-probe hits. Never requires a subnet."""

    sources: list[str] = []
    candidates: list[DiscoveryCandidate] = []
    if read_arp:
        text = arp_text if arp_text is not None else read_arp_table_text(arp_runner)
        if text:
            sources.append(DISCOVERY_SOURCE_ARP)
            candidates.extend(parse_arp_table(text))
    for src_ip, payload, port in datagrams:
        item = candidate_from_udp_datagram(src_ip, payload, port=port)
        if item is None:
            continue
        if DISCOVERY_SOURCE_UDP not in sources:
            sources.append(DISCOVERY_SOURCE_UDP)
        candidates.append(item)

    merged: dict[str, DiscoveryCandidate] = {}
    for item in candidates:
        prior = merged.get(item.ip)
        if prior is None:
            merged[item.ip] = item
            continue
        merged[item.ip] = DiscoveryCandidate(
            ip=item.ip,
            mac=item.mac or prior.mac,
            model=item.model or prior.model,
            source="+".join(
                dict.fromkeys([prior.source, item.source])
            ),
            vendor_hint=item.vendor_hint or prior.vendor_hint,
            identity_status="incomplete",
            board_target="",
            confirmed_miner=False,
            stale=bool(item.stale and prior.stale),
        )

    if not any(not item.stale for item in merged.values()):
        for raw_ip in presence_hits:
            ip = _usable_ipv4(str(raw_ip))
            if not ip or ip in merged:
                continue
            if DISCOVERY_SOURCE_PRESENCE not in sources:
                sources.append(DISCOVERY_SOURCE_PRESENCE)
            merged[ip] = DiscoveryCandidate(
                ip=ip,
                source=DISCOVERY_SOURCE_PRESENCE,
                identity_status="incomplete",
            )

    ordered = tuple(merged.values())
    fresh = tuple(item for item in ordered if not item.stale)
    if fresh:
        reason = (
            f"Found {len(fresh)} neighbour(s) without a CIDR identify sweep. "
            "MAC/model are hints; Identify still required."
        )
        cidr_required = False
    else:
        reason = (
            "ARP is empty or stale. Run a cheap presence probe, then identify "
            "only responders — do not 6-port-scan a whole CIDR first."
        )
        cidr_required = False
    return LanDiscoveryResult(
        candidates=ordered,
        sources=tuple(sources),
        cidr_required=cidr_required,
        reason=reason,
    )


async def probe_presence(
    ips: list[str],
    *,
    timeout: float = 0.3,
    concurrency: int = 80,
) -> tuple[str, ...]:
    """Cheap TCP:80 presence probe. Not firmware identify."""

    import asyncio

    from dcent_toolbox.utils.network import scan_ports

    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(ip: str) -> str:
        async with sem:
            try:
                open_ports = await scan_ports(ip, [80], timeout)
            except OSError:
                return ""
            return ip if open_ports else ""

    results = await asyncio.gather(*(one(ip) for ip in ips))
    return tuple(ip for ip in results if ip)


async def neighbour_first_identify(
    *,
    fallback_cidr: str = "",
    timeout: float = 1.0,
    concurrency: int = 50,
    identify: bool = True,
    miners_only: bool = False,
    arp_text: str | None = None,
    read_arp: bool = True,
    presence_hits: Iterable[str] | None = None,
    probe: bool = True,
) -> tuple[list, LanDiscoveryResult]:
    """ARP/UDP first, then presence-probe responders, then identify.

    Never starts a 6-port CIDR identify. Tests inject ``arp_text`` /
    ``presence_hits`` so no live network is required.
    """

    from dcent_toolbox.core.scanner import scan_hosts

    found = discover_without_cidr(
        arp_text=arp_text,
        read_arp=read_arp,
        presence_hits=presence_hits or (),
    )
    ips = list(found.ips())
    if not ips and probe and fallback_cidr and presence_hits is None:
        hits = await probe_presence(
            list(presence_probe_targets(fallback_cidr)),
            timeout=min(timeout, 0.3),
            concurrency=concurrency,
        )
        found = discover_without_cidr(
            arp_text="", read_arp=False, presence_hits=hits
        )
        ips = list(found.ips())
    if not ips:
        return [], found
    miners = await scan_hosts(
        ips,
        timeout=timeout,
        concurrency=concurrency,
        identify=identify,
        miners_only=miners_only,
    )
    return miners, found
