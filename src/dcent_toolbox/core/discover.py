# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only, operator-scoped miner fleet discovery.

The orchestration is transport-injected so classification and concurrency are
fully desk-testable.  Only :class:`LiveDiscoveryProbe` opens sockets, and it
performs reads on the three existing miner surfaces: cgminer API, web, and SSH.
Discovery never selects a writer or authorizes a later action.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from typing import Any, Callable, Protocol

from dcent_toolbox.core.stock_onramp import (
    STOCK_SURFACES,
    classify_board_marker,
    parse_stock_label,
)

DISCOVER_STATE_COMPLETED = "completed"
DISCOVER_STATE_INPUT_ERROR = "input_error"
DISCOVER_STATE_FAILED = "scan_failed"
DEVICE_CONTACT_SCAN = "C1_read_probe"

OS_TYPE_STOCK = "stock"
OS_TYPE_DCENT = "dcent"
OS_TYPE_UNKNOWN = "unknown"
OS_TYPE_DISPLAY = {
    OS_TYPE_STOCK: "Stock",
    OS_TYPE_DCENT: "DCENT",
    OS_TYPE_UNKNOWN: "Unknown",
}

MAX_DISCOVERY_HOSTS = 4096
MAX_DISCOVERY_CONCURRENCY = 256


class DiscoverRangeError(ValueError):
    """The explicit operator range is absent, invalid, or over the bound."""


@dataclass(frozen=True)
class WebEvidence:
    digest_challenge: bool = False
    system_info: dict[str, Any] | None = None
    dcent_info: dict[str, Any] | None = None


@dataclass(frozen=True)
class SshEvidence:
    reachable: bool = False
    cpuinfo_text: str = ""


class DiscoveryProbe(Protocol):
    """Read-only device seam used by :func:`discover_host`."""

    def probe_surfaces(self, host: str) -> set[str]: ...

    def cgminer_summary(self, host: str) -> dict[str, Any] | None: ...

    def web_evidence(self, host: str) -> WebEvidence: ...

    def ssh_evidence(self, host: str) -> SshEvidence: ...


@dataclass(frozen=True)
class DiscoveryRow:
    host: str
    os_type: str
    board_family: str
    stock_label: str
    model: str
    source_surface: str
    surfaces: frozenset[str]
    notes: tuple[str, ...]

    @property
    def os_type_display(self) -> str:
        return OS_TYPE_DISPLAY.get(self.os_type, OS_TYPE_DISPLAY[OS_TYPE_UNKNOWN])

    def to_json_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["surfaces"] = sorted(self.surfaces)
        payload["notes"] = list(self.notes)
        return payload


@dataclass(frozen=True)
class DiscoveryResult:
    ranges: str
    hosts_scanned: int
    rows: tuple[DiscoveryRow, ...]
    state: str = DISCOVER_STATE_COMPLETED
    device_contact: str = DEVICE_CONTACT_SCAN

    @property
    def devices_found(self) -> int:
        return len(self.rows)

    @property
    def detail(self) -> str:
        return (
            f"read-only scan completed: {self.hosts_scanned} host(s) checked, "
            f"{self.devices_found} device(s) answered"
        )

    def to_json_dict(self) -> dict[str, object]:
        return {
            "discover_state": self.state,
            "device_contact": self.device_contact,
            "ranges": self.ranges,
            "hosts_scanned": self.hosts_scanned,
            "devices_found": self.devices_found,
            "detail": self.detail,
            "results": [row.to_json_dict() for row in self.rows],
        }


def _usable_host(address: ipaddress.IPv4Address) -> bool:
    return not (
        address.is_loopback or address.is_multicast or address.is_unspecified or address.is_reserved
    )


def expand_ranges(spec: str, *, max_hosts: int = MAX_DISCOVERY_HOSTS) -> list[str]:
    """Expand comma-separated IPv4 CIDRs/single IPs deterministically."""

    if not isinstance(spec, str) or not spec.strip():
        raise DiscoverRangeError("at least one explicit IPv4 range is required")
    if not isinstance(max_hosts, int) or isinstance(max_hosts, bool) or max_hosts < 1:
        raise DiscoverRangeError("host bound is invalid")
    expanded: list[str] = []
    seen: set[str] = set()
    tokens = [part.strip() for part in spec.split(",")]
    if not tokens or any(not part for part in tokens):
        raise DiscoverRangeError("range list contains an empty entry")
    for token in tokens:
        try:
            network = ipaddress.ip_network(token if "/" in token else f"{token}/32", strict=False)
        except ValueError as exc:
            raise DiscoverRangeError(f"invalid IPv4 range: {token!r}") from exc
        if not isinstance(network, ipaddress.IPv4Network):
            raise DiscoverRangeError("IPv6 discovery ranges are not supported")
        addresses = network.hosts()
        for address in addresses:
            if not _usable_host(address):
                continue
            rendered = str(address)
            if rendered in seen:
                continue
            seen.add(rendered)
            expanded.append(rendered)
            if len(expanded) > max_hosts:
                raise DiscoverRangeError(
                    f"expanded range exceeds the {max_hosts}-host safety bound"
                )
    if not expanded:
        raise DiscoverRangeError("range contains zero usable IPv4 hosts")
    return expanded


def _dcent_web_marker(info: dict[str, Any] | None) -> bool:
    if not isinstance(info, dict) or not info:
        return False
    flattened = " ".join(
        [*(str(key) for key in info), *(str(value) for value in info.values())]
    ).casefold()
    return "dcent" in flattened or "axeosversion" in flattened


def classify_discovered_host(
    host: str,
    *,
    surfaces: set[str],
    summary: dict[str, Any] | None = None,
    web: WebEvidence | None = None,
    ssh: SshEvidence | None = None,
) -> DiscoveryRow:
    """Classify one answering host from explicit read-only evidence."""

    web = web or WebEvidence()
    ssh = ssh or SshEvidence()
    notes: list[str] = []
    stock_label = ""
    model = ""

    if _dcent_web_marker(web.dcent_info):
        os_type = OS_TYPE_DCENT
        model_value = (web.dcent_info or {}).get("deviceModel")
        model = str(model_value or "")
        source_surface = "stock_web"
    elif web.digest_challenge or isinstance(web.system_info, dict):
        os_type = OS_TYPE_STOCK
        source_surface = "stock_web"
        if web.digest_challenge:
            notes.append("stock_web_digest_challenge_seen")
        raw_label = None
        if isinstance(web.system_info, dict):
            raw_label = web.system_info.get("system_filesystem_version")
            model = str(web.system_info.get("minertype") or web.system_info.get("miner_type") or "")
        stock_label = parse_stock_label(str(raw_label) if raw_label is not None else None) or ""
        if not stock_label:
            notes.append("stock_label_not_read")
    else:
        os_type = OS_TYPE_UNKNOWN
        source_surface = ""
        if summary:
            notes.append("cgminer_first_cut_unconfirmed")

    family = classify_board_marker(ssh.cpuinfo_text) if ssh.reachable else None
    board_family = family or "unknown"
    if not ssh.reachable or not ssh.cpuinfo_text:
        notes.append("ssh_board_marker_not_read")
    elif family is None:
        notes.append("unknown_stock_refused: cpuinfo marker is not admitted")

    if not source_surface:
        source_surface = next((name for name, _port in STOCK_SURFACES if name in surfaces), "")
    return DiscoveryRow(
        host=host,
        os_type=os_type,
        board_family=board_family,
        stock_label=stock_label,
        model=model,
        source_surface=source_surface,
        surfaces=frozenset(surfaces),
        notes=tuple(notes),
    )


def discover_host(host: str, probe: DiscoveryProbe) -> DiscoveryRow | None:
    """Probe and classify one host; no answering surface means no row."""

    surfaces = set(probe.probe_surfaces(host))
    known_surfaces = {name for name, _port in STOCK_SURFACES}
    surfaces.intersection_update(known_surfaces)
    if not surfaces:
        return None
    summary = probe.cgminer_summary(host) if "cgminer_api" in surfaces else None
    web = probe.web_evidence(host) if "stock_web" in surfaces else WebEvidence()
    ssh = probe.ssh_evidence(host) if "ssh" in surfaces else SshEvidence()
    return classify_discovered_host(
        host,
        surfaces=surfaces,
        summary=summary,
        web=web,
        ssh=ssh,
    )


def discover_fleet(
    ranges: str,
    probe: DiscoveryProbe,
    *,
    concurrency: int = 32,
) -> DiscoveryResult:
    """Scan an explicit range with bounded concurrency and stable ordering."""

    hosts = expand_ranges(ranges)
    if (
        not isinstance(concurrency, int)
        or isinstance(concurrency, bool)
        or concurrency < 1
        or concurrency > MAX_DISCOVERY_CONCURRENCY
    ):
        raise DiscoverRangeError(f"concurrency must be 1..{MAX_DISCOVERY_CONCURRENCY}")
    rows: list[DiscoveryRow] = []
    with ThreadPoolExecutor(max_workers=min(concurrency, len(hosts))) as pool:
        futures = {pool.submit(discover_host, host, probe): host for host in hosts}
        for future in as_completed(futures):
            try:
                row = future.result()
            except Exception:  # one bad host never aborts the bounded fleet scan
                continue
            if row is not None:
                rows.append(row)
    rows.sort(key=lambda row: int(ipaddress.ip_address(row.host)))
    return DiscoveryResult(ranges=ranges.strip(), hosts_scanned=len(hosts), rows=tuple(rows))


PortProber = Callable[[str, int], bool]


def make_retrying_port_prober(
    prober: PortProber,
    *,
    retries: int,
    sleeper: Callable[[float], None] = time.sleep,
    retry_delay_s: float = 0.1,
) -> PortProber:
    """Wrap a port probe with an exact, injected retry policy."""

    if not isinstance(retries, int) or isinstance(retries, bool) or retries < 0:
        raise ValueError("retries must be a non-negative integer")
    if retry_delay_s < 0:
        raise ValueError("retry delay must be non-negative")

    def _probe(host: str, port: int) -> bool:
        for attempt in range(retries + 1):
            try:
                if prober(host, port):
                    return True
            except Exception:
                pass
            if attempt < retries:
                sleeper(retry_delay_s)
        return False

    return _probe


class LiveDiscoveryProbe:
    """Socket-capable read-only adapter, constructed only by the CLI."""

    def __init__(
        self,
        *,
        timeout_s: float = 1.0,
        retries: int = 0,
        sleeper: Callable[[float], None] = time.sleep,
        ssh_user: str | None = None,
        ssh_password: str | None = None,
        web_user: str | None = None,
        web_password: str | None = None,
    ) -> None:
        if timeout_s <= 0 or timeout_s > 30:
            raise ValueError("discovery timeout must be >0 and <=30 seconds")
        self.timeout_s = float(timeout_s)
        self.ssh_user = ssh_user
        self.ssh_password = ssh_password
        self.web_user = web_user
        self.web_password = web_password
        self._port_probe = make_retrying_port_prober(
            self._probe_port_once,
            retries=retries,
            sleeper=sleeper,
        )

    def _probe_port_once(self, host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=self.timeout_s):
                return True
        except OSError:
            return False

    def probe_surfaces(self, host: str) -> set[str]:
        return {name for name, port in STOCK_SURFACES if self._port_probe(host, port)}

    def cgminer_summary(self, host: str) -> dict[str, Any] | None:
        payload = b'{"command":"summary"}\n'
        try:
            with socket.create_connection((host, 4028), timeout=self.timeout_s) as connection:
                connection.settimeout(self.timeout_s)
                connection.sendall(payload)
                data = bytearray()
                while len(data) <= 1024 * 1024:
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                if len(data) > 1024 * 1024:
                    return None
            value = json.loads(bytes(data).rstrip(b"\x00\r\n").decode("utf-8"))
            return value if isinstance(value, dict) else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    def web_evidence(self, host: str) -> WebEvidence:
        try:
            import httpx
        except ImportError:
            return WebEvidence()
        digest = False
        system_info: dict[str, Any] | None = None
        dcent_info: dict[str, Any] | None = None
        try:
            with httpx.Client(timeout=self.timeout_s, follow_redirects=False) as client:
                landing = client.get(f"http://{host}/")
                digest = "digest" in landing.headers.get("www-authenticate", "").casefold()
                try:
                    response = client.get(f"http://{host}/api/system/info")
                    candidate = response.json() if response.status_code == 200 else None
                    if isinstance(candidate, dict):
                        dcent_info = candidate
                except (httpx.HTTPError, ValueError):
                    pass
                if self.web_user is not None and self.web_password is not None:
                    auth = httpx.DigestAuth(self.web_user, self.web_password)
                    response = client.get(f"http://{host}/cgi-bin/get_system_info.cgi", auth=auth)
                    candidate = response.json() if response.status_code == 200 else None
                    if isinstance(candidate, dict):
                        system_info = candidate
        except httpx.HTTPError:
            pass
        return WebEvidence(
            digest_challenge=digest,
            system_info=system_info,
            dcent_info=dcent_info,
        )

    def ssh_evidence(self, host: str) -> SshEvidence:
        if self.ssh_user is None or self.ssh_password is None:
            return SshEvidence()
        try:
            from dcent_toolbox.transport.ssh import ssh_command

            output = asyncio.run(
                ssh_command(
                    host,
                    self.ssh_user,
                    self.ssh_password,
                    "cat /proc/cpuinfo",
                    timeout=self.timeout_s,
                )
            )
        except (RuntimeError, OSError):
            output = None
        return SshEvidence(
            reachable=output is not None,
            cpuinfo_text=output or "",
        )


__all__ = [
    "DEVICE_CONTACT_SCAN",
    "DISCOVER_STATE_COMPLETED",
    "DISCOVER_STATE_FAILED",
    "DISCOVER_STATE_INPUT_ERROR",
    "OS_TYPE_DCENT",
    "OS_TYPE_DISPLAY",
    "OS_TYPE_STOCK",
    "OS_TYPE_UNKNOWN",
    "DiscoverRangeError",
    "DiscoveryProbe",
    "DiscoveryResult",
    "DiscoveryRow",
    "LiveDiscoveryProbe",
    "SshEvidence",
    "WebEvidence",
    "classify_discovered_host",
    "discover_fleet",
    "discover_host",
    "expand_ranges",
    "make_retrying_port_prober",
]
