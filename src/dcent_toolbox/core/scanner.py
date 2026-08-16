# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Async network scanner — discover miners on the network."""

from __future__ import annotations

import asyncio

from dcent_toolbox.core.miner import Miner, FirmwareType, MinerMake
from dcent_toolbox.core.detector import (
    _btminer_get_version,
    _is_avalon_version_record,
    _is_bitmain_version_record,
    _is_btminer_version_payload,
    _version_record,
)
from dcent_toolbox.transport.cgminer_api import get_version
from dcent_toolbox.transport.http import http_get, http_get_json
from dcent_toolbox.utils.logging import log
from dcent_toolbox.utils.network import parse_network, scan_ports


async def scan_network(
    network: str,
    ports: list[int] | None = None,
    timeout: float = 1.0,
    concurrency: int = 50,
    identify: bool = True,
    miners_only: bool = False,
) -> list[Miner]:
    """Scan a network range for miners.

    Checks HTTP (80), SSH (22), API (4028) ports and optionally identifies
    the firmware via HTTP fingerprinting + a CGMiner API probe.

    When ``miners_only`` is True, only hosts that POSITIVELY fingerprint as
    a miner (``confirmed_miner``) are returned — a bare open port (router,
    NAS, printer, IP camera on 80/22) is excluded. The TUI uses this so the
    DEVICES list stays clean; ``dcent scan`` defaults to False so it can
    still show every responding host.
    """
    if ports is None:
        # 80/22/4028 = HTTP / SSH / CGMiner-BTMiner API. 8080 = alt-HTTP;
        # 443 = WhatsMiner WebUI / TLS; 4433 = WhatsMiner BTMiner V3 RPC.
        ports = [80, 22, 4028, 8080, 443, 4433]

    ips = parse_network(network)
    return await scan_hosts(
        ips,
        ports=ports,
        timeout=timeout,
        concurrency=concurrency,
        identify=identify,
        miners_only=miners_only,
    )


async def scan_hosts(
    ips: list[str],
    ports: list[int] | None = None,
    timeout: float = 1.0,
    concurrency: int = 50,
    identify: bool = True,
    miners_only: bool = False,
) -> list[Miner]:
    """Scan an explicit IP list. Used by ARP/UDP discovery (no CIDR)."""

    if ports is None:
        ports = [80, 22, 4028, 8080, 443, 4433]

    log.info(f"Scanning {len(ips)} addresses on ports {ports}")

    miners: list[Miner] = []
    semaphore = asyncio.Semaphore(concurrency)

    async def check_ip(ip: str) -> Miner | None:
        async with semaphore:
            open_ports = await scan_ports(ip, ports, timeout)
            if not open_ports:
                return None
            miner = Miner(ip=ip, ports_open=open_ports)
            if identify:
                await _identify(miner, timeout=timeout + 2)
            return miner

    tasks = [check_ip(ip) for ip in ips]
    results = await asyncio.gather(*tasks)

    for result in results:
        if result is None:
            continue
        if miners_only and not result.confirmed_miner:
            continue
        miners.append(result)

    log.info(f"Found {len(miners)} hosts ({sum(1 for m in miners if m.confirmed_miner)} confirmed miners)")
    return miners


async def _identify(miner: Miner, timeout: float = 3.0) -> None:
    """Positively fingerprint a host using the same unauthenticated stack as detect.

    HTTP digest-challenge, DCENT/VNish APIs, Luci, root-page fingerprints,
    CGMiner/BTMiner 4028, and WhatsMiner V3 on 4433. No SSH. Sets
    ``confirmed_miner`` only on a real miner signal.
    """
    from dcent_toolbox.core import detector

    if 80 in miner.ports_open or 8080 in miner.ports_open:
        await detector._detect_via_http(miner)

    if 4028 in miner.ports_open or 4433 in miner.ports_open:
        await detector._detect_via_api(miner)

    if miner.firmware != FirmwareType.UNKNOWN:
        miner.confirmed_miner = True
        return

    evidence = getattr(miner.platform, "evidence", None) or []
    if any(str(item).startswith("api:VERSION") for item in evidence):
        miner.confirmed_miner = True


async def _identify_via_http(miner: Miner, timeout: float = 3.0) -> None:
    """HTTP identify — same unauthenticated digest/API/root stack as detect."""
    from dcent_toolbox.core import detector

    await detector._detect_via_http(miner)
    if miner.firmware != FirmwareType.UNKNOWN:
        miner.confirmed_miner = True
