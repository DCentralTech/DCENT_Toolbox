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
    """Positively fingerprint a host as a miner via HTTP + CGMiner API.

    Sets ``miner.confirmed_miner`` only on a real miner signal. HTTP-only
    hosts that match no signature stay unconfirmed (they are likely not
    miners).
    """
    ip = miner.ip

    if 80 in miner.ports_open:
        await _identify_via_http(miner, timeout=timeout)

    # CGMiner API (port 4028) is a strong positive miner signal even when the
    # web UI is unrecognised — LuxOS / BraiinsOS / stock / Avalon all answer
    # `version`. But a 4028 responder is NOT automatically Bitmain: only set
    # make=BITMAIN on a POSITIVE Bitmain signal (BMMiner field or "Antminer"
    # Type). Avalon (PROD=AvalonMiner) → CANAAN; a bare CGMiner box keeps an
    # UNKNOWN make and lets the authenticated detector pin the vendor.
    if not miner.confirmed_miner and 4028 in miner.ports_open:
        data = await get_version(ip, timeout=timeout)
        v = _version_record(data)
        if data is not None and v:
            miner.confirmed_miner = True
            miner.model = v.get("Type", miner.model) or v.get("MODEL", miner.model) or miner.model
            if _is_avalon_version_record(v):
                miner.make = MinerMake.CANAAN
                miner.firmware = FirmwareType.STOCK_CANAAN
                prod = str(v.get("PROD") or v.get("MODEL") or "")
                if prod:
                    miner.model = prod
            elif _is_bitmain_version_record(v):
                miner.make = MinerMake.BITMAIN
                miner.firmware = FirmwareType.STOCK_BITMAIN
            elif "CGMiner" in v:
                # Could be stock / BraiinsOS / LuxOS / DCENT_OS — leave the
                # precise firmware AND make to the authenticated detector.
                # The host is a confirmed miner regardless; do NOT guess Bitmain.
                pass

    # WhatsMiner (MicroBT) speaks a {"cmd": ...} shape that the CGMiner probe
    # above does not identify. Probe it explicitly so WhatsMiners stop falling
    # through unconfirmed / mislabeled.
    if not miner.confirmed_miner and 4028 in miner.ports_open:
        btminer = await _btminer_get_version(ip, timeout=timeout)
        if _is_btminer_version_payload(btminer):
            miner.confirmed_miner = True
            miner.make = MinerMake.MICROBT
            miner.firmware = FirmwareType.STOCK_WHATSMINER
            msg = btminer.get("Msg") if isinstance(btminer, dict) else None
            if isinstance(msg, dict):
                miner.model = msg.get("model") or msg.get("miner_type") or miner.model


async def _identify_via_http(miner: Miner, timeout: float = 3.0) -> None:
    """Try to identify miner type via HTTP fingerprinting."""
    ip = miner.ip

    # Try stock Bitmain CGI (digest auth)
    data = await http_get_json(
        f"http://{ip}/cgi-bin/get_system_info.cgi",
        username="root", password="root",
        timeout=timeout, digest_auth=True,
    )
    if data:
        miner.model = data.get("minertype", "")
        miner.firmware_version = data.get("system_filesystem_version", "")
        miner.firmware = FirmwareType.STOCK_BITMAIN
        miner.make = MinerMake.BITMAIN
        miner.confirmed_miner = True
        return

    # Try BraiinsOS
    resp = await http_get(f"http://{ip}/cgi-bin/luci/", timeout=timeout)
    if resp and resp.status_code == 200 and "braiins" in resp.text.lower():
        miner.firmware = FirmwareType.BRAIINSOS
        miner.make = MinerMake.BITMAIN
        miner.confirmed_miner = True
        return

    # Try VNish / Stock / DCENTos via root page
    resp = await http_get(f"http://{ip}/", timeout=timeout)
    if resp and resp.status_code == 200:
        text = resp.text.lower()
        if "vnish" in text:
            miner.firmware = FirmwareType.VNISH
            miner.make = MinerMake.BITMAIN
            miner.confirmed_miner = True
        elif "luxos" in text or "luxminer" in text:
            miner.firmware = FirmwareType.LUXOS
            miner.make = MinerMake.BITMAIN
            miner.confirmed_miner = True
        elif "dcentos" in text or "dcentral" in text:
            miner.firmware = FirmwareType.DCENTOS
            miner.make = MinerMake.BITMAIN
            miner.confirmed_miner = True
        elif "axeos" in text or "bitaxe" in text:
            miner.firmware = FirmwareType.BITAXE
            miner.make = MinerMake.BITAXE
            miner.confirmed_miner = True
        elif "avalon" in text or "canaan" in text:
            miner.firmware = FirmwareType.STOCK_CANAAN
            miner.make = MinerMake.CANAAN
            miner.confirmed_miner = True
        elif "antminer" in text:
            miner.firmware = FirmwareType.STOCK_BITMAIN
            miner.make = MinerMake.BITMAIN
            miner.confirmed_miner = True
        elif "whatsminer" in text or "microbt" in text:
            miner.firmware = FirmwareType.STOCK_WHATSMINER
            miner.make = MinerMake.MICROBT
            miner.confirmed_miner = True
