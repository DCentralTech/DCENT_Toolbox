"""Regression pins for the operator-reported scanner false-positives.

A host that merely has port 80/22 open (router / NAS / printer / IP
camera) must NOT be reported as a miner. Only a POSITIVE fingerprint —
a stock-Bitmain digest challenge, a known firmware string, or a CGMiner
API response on 4028 — sets ``confirmed_miner`` and survives the
``miners_only`` filter the TUI uses.
"""

import asyncio

from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake
from dcent_toolbox.core import scanner


class _Resp:
    def __init__(self, status_code=200, text="", headers=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


def _patch(monkeypatch, *, open_ports, http_json=None, http_resp=None, version=None, btminer=None, v3=None):
    from dcent_toolbox.core import detector
    from dcent_toolbox.backends import whatsminer_v3

    async def _scan_ports(ip, ports, timeout):
        return [p for p in ports if p in open_ports]

    async def _http_get_json(*_a, **_k):
        return http_json

    async def _http_get(*_a, **_k):
        return http_resp

    async def _get_version(*_a, **_k):
        return version

    async def _btminer(*_a, **_k):
        return btminer

    async def _v3(*_a, **_k):
        return v3

    monkeypatch.setattr(scanner, "scan_ports", _scan_ports)
    monkeypatch.setattr(detector, "http_get_json", _http_get_json)
    monkeypatch.setattr(detector, "http_get", _http_get)
    monkeypatch.setattr(detector, "get_version", _get_version)
    monkeypatch.setattr(detector, "_btminer_get_version", _btminer)
    monkeypatch.setattr(whatsminer_v3, "probe_v3_device_info", _v3)


def test_http_only_router_is_not_a_confirmed_miner(monkeypatch):
    # Port 80 open, every probe returns nothing — a web device, not a miner.
    _patch(monkeypatch, open_ports={80}, http_json=None, http_resp=None, version=None)
    miners = asyncio.run(scanner.scan_network("10.0.0.5", identify=True))
    assert len(miners) == 1
    assert miners[0].confirmed_miner is False
    # And miners_only filters it out entirely (what the TUI requests).
    only = asyncio.run(
        scanner.scan_network("10.0.0.5", identify=True, miners_only=True)
    )
    assert only == []


def test_cgminer_api_on_4028_confirms_a_miner(monkeypatch):
    _patch(
        monkeypatch,
        open_ports={4028},
        version={"VERSION": [{"Type": "Antminer S19j Pro", "CGMiner": "1.0"}]},
    )
    only = asyncio.run(
        scanner.scan_network("10.0.0.5", identify=True, miners_only=True)
    )
    assert len(only) == 1
    assert only[0].confirmed_miner is True
    assert only[0].model == "Antminer S19j Pro"


def test_luxos_root_page_confirms_a_miner(monkeypatch):
    _patch(
        monkeypatch,
        open_ports={80},
        http_json=None,
        http_resp=_Resp(text="<title>LuxOS luxminer dashboard</title>"),
    )
    only = asyncio.run(
        scanner.scan_network("10.0.0.5", identify=True, miners_only=True)
    )
    assert len(only) == 1
    assert only[0].firmware == FirmwareType.LUXOS
    assert only[0].confirmed_miner is True


def test_miner_defaults_to_unconfirmed():
    assert Miner(ip="1.2.3.4").confirmed_miner is False


# ---------------------------------------------------------------------------
# Multi-vendor scanner branches + the no-false-Bitmain invariant (synthesis
# PB-7). A 4028 responder is NOT automatically Bitmain.
# ---------------------------------------------------------------------------


def test_avalon_cgminer_api_is_canaan_not_bitmain(monkeypatch):
    _patch(
        monkeypatch,
        open_ports={4028},
        version={"VERSION": [{"PROD": "AvalonMiner 1366", "CGMiner": "4.11.1"}]},
    )
    only = asyncio.run(scanner.scan_network("10.0.0.5", identify=True, miners_only=True))
    assert len(only) == 1
    assert only[0].confirmed_miner is True
    assert only[0].make == MinerMake.CANAAN
    assert only[0].make != MinerMake.BITMAIN
    assert only[0].firmware == FirmwareType.STOCK_CANAAN
    assert only[0].model == "AvalonMiner 1366"


def test_bare_cgminer_api_does_not_force_bitmain_make(monkeypatch):
    """A confirmed CGMiner host with no Bitmain/Avalon signal stays make
    UNKNOWN — the scanner must not silently mis-route it to Bitmain."""
    _patch(
        monkeypatch,
        open_ports={4028},
        version={"VERSION": [{"CGMiner": "4.11.1", "API": "3.7"}]},
    )
    miners = asyncio.run(scanner.scan_network("10.0.0.5", identify=True))
    assert len(miners) == 1
    assert miners[0].confirmed_miner is True
    assert miners[0].make != MinerMake.BITMAIN
    assert miners[0].make == MinerMake.UNKNOWN


def test_bitmain_bmminer_api_still_confirms_bitmain(monkeypatch):
    _patch(
        monkeypatch,
        open_ports={4028},
        version={"VERSION": [{"BMMiner": "2.1.0", "Type": "Antminer S19"}]},
    )
    only = asyncio.run(scanner.scan_network("10.0.0.5", identify=True, miners_only=True))
    assert len(only) == 1
    assert only[0].make == MinerMake.BITMAIN
    assert only[0].firmware == FirmwareType.STOCK_BITMAIN


def test_whatsminer_btminer_api_confirms_microbt(monkeypatch):
    """A host that answers ONLY the BTMiner {"cmd":...} shape (CGMiner probe
    returns None) is confirmed as MicroBT/WhatsMiner."""
    _patch(
        monkeypatch,
        open_ports={4028},
        version=None,
        btminer={"STATUS": "S", "Msg": {"fw_ver": "REL", "model": "M50S"}},
    )
    only = asyncio.run(scanner.scan_network("10.0.0.5", identify=True, miners_only=True))
    assert len(only) == 1
    assert only[0].confirmed_miner is True
    assert only[0].make == MinerMake.MICROBT
    assert only[0].make != MinerMake.BITMAIN
    assert only[0].firmware == FirmwareType.STOCK_WHATSMINER
    assert only[0].model == "M50S"


def test_avalon_http_root_page_is_canaan(monkeypatch):
    _patch(
        monkeypatch,
        open_ports={80},
        http_resp=_Resp(text="<title>Avalon Miner Dashboard</title>"),
    )
    only = asyncio.run(scanner.scan_network("10.0.0.5", identify=True, miners_only=True))
    assert len(only) == 1
    assert only[0].firmware == FirmwareType.STOCK_CANAAN
    assert only[0].make == MinerMake.CANAAN


def test_whatsminer_http_root_page_is_microbt(monkeypatch):
    _patch(
        monkeypatch,
        open_ports={80},
        http_resp=_Resp(text="<title>WhatsMiner WebUI</title>"),
    )
    only = asyncio.run(scanner.scan_network("10.0.0.5", identify=True, miners_only=True))
    assert len(only) == 1
    assert only[0].firmware == FirmwareType.STOCK_WHATSMINER
    assert only[0].make == MinerMake.MICROBT


def test_default_scan_ports_include_8080_443_4433(monkeypatch):
    """The scanner default port list must include the WhatsMiner WebUI/TLS
    (443), V3 RPC (4433) and alt-HTTP (8080) ports so those vendors are
    reachable during discovery."""
    captured_ports = []

    async def _scan_ports(ip, ports, timeout):
        captured_ports.extend(ports)
        return []

    monkeypatch.setattr(scanner, "scan_ports", _scan_ports)
    asyncio.run(scanner.scan_network("10.0.0.5", identify=False))

    for port in (80, 22, 4028, 8080, 443, 4433):
        assert port in captured_ports


def test_stock_digest_challenge_confirms_bitmain_without_root_html(monkeypatch):
    digest = _Resp(
        status_code=401,
        text="",
        headers={
            "www-authenticate": 'Digest realm="Antminer Configuration"',
            "server": "lighttpd/1.4.32",
        },
    )
    _patch(monkeypatch, open_ports={80}, http_json=None, http_resp=digest)
    only = asyncio.run(
        scanner.scan_network("10.0.0.5", identify=True, miners_only=True)
    )
    assert len(only) == 1
    assert only[0].confirmed_miner is True
    assert only[0].firmware == FirmwareType.STOCK_BITMAIN
    assert only[0].make == MinerMake.BITMAIN


def test_whatsminer_v3_on_4433_only_confirms_microbt(monkeypatch):
    v3_reply = {
        "code": 0,
        "msg": {"miner": {"type": "M60S"}, "salt": "SIMV3", "fw_ver": "20241201"},
    }
    _patch(
        monkeypatch,
        open_ports={4433},
        version=None,
        btminer=None,
        v3=v3_reply,
    )
    only = asyncio.run(
        scanner.scan_network("10.0.0.5", identify=True, miners_only=True)
    )
    assert len(only) == 1
    assert only[0].confirmed_miner is True
    assert only[0].make == MinerMake.MICROBT
    assert only[0].firmware == FirmwareType.STOCK_WHATSMINER
