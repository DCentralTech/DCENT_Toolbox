"""Tests for core modules — no network required."""

import asyncio

import pytest

from dcent_toolbox import __version__
from dcent_toolbox.backends import get_backend_metadata
from dcent_toolbox.core.batch import BatchResult, run_batch
from dcent_toolbox.core.miner import (
    Miner, FirmwareType, MinerMake, MinerStatus, PoolConfig,
)
from dcent_toolbox.core.credentials import get_credentials, ALL_CREDENTIALS
from dcent_toolbox.utils.network import parse_network
from dcent_toolbox.utils.targets import resolve_targets


# ── Version ──────────────────────────────────────────────────────────────────

def test_version():
    assert __version__ == "2.5.0"


# ── Miner Model ─────────────────────────────────────────────────────────────

def test_miner_defaults():
    m = Miner(ip="192.168.1.100")
    assert m.ip == "192.168.1.100"
    assert m.firmware == FirmwareType.UNKNOWN
    assert m.make == MinerMake.UNKNOWN
    assert m.ports_open == []
    assert m.credentials is None
    assert not m.has_http
    assert not m.has_ssh
    assert not m.has_api
    assert m.platform.firmware_family == "unknown"
    assert m.platform.board_family == "unknown"
    assert m.platform.capabilities == ["detect"]


def test_miner_port_properties():
    m = Miner(ip="1.1.1.1", ports_open=[80, 22, 4028])
    assert m.has_http
    assert m.has_ssh
    assert m.has_api


def test_miner_to_dict():
    m = Miner(
        ip="192.168.1.1",
        make=MinerMake.BITMAIN,
        model="Antminer S9",
        firmware=FirmwareType.STOCK_BITMAIN,
    )
    d = m.to_dict()
    assert d["ip"] == "192.168.1.1"
    assert d["make"] == "bitmain"
    assert d["firmware"] == "stock"
    assert d["platform"]["firmware_family"] == "stock-bitmain"
    assert d["platform"]["capabilities"] == ["detect"]
    assert d["platform"]["board_target"] != "Antminer S9"


def test_backend_metadata_is_truthful_for_supported_backends():
    stock = get_backend_metadata(FirmwareType.STOCK_BITMAIN)
    braiins = get_backend_metadata(FirmwareType.BRAIINSOS)
    luxos = get_backend_metadata(FirmwareType.LUXOS)
    bitaxe = get_backend_metadata(FirmwareType.BITAXE)
    whatsminer = get_backend_metadata(FirmwareType.STOCK_WHATSMINER)

    assert stock.backend_id == "stock-antminer"
    assert "pools-rw" in stock.capabilities
    assert "config-rw" in stock.capabilities
    assert stock.transports == ("http-cgi", "cgminer-rpc", "ssh")

    assert braiins.backend_id == "braiinsos"
    assert "pools-rw" in braiins.capabilities
    assert "config-rw" in braiins.capabilities

    assert luxos.backend_id == "luxos"
    assert "pools-rw" in luxos.capabilities
    assert "config-read" in luxos.capabilities
    assert "monitoring" in luxos.capabilities

    assert bitaxe.backend_id == "bitaxe"
    assert "flash-ota" in bitaxe.capabilities
    assert "restore" in bitaxe.capabilities

    assert whatsminer.backend_id == "whatsminer"
    # WhatsMiner is no longer a read-only stub: the W7/W8 backend implements
    # the BTMiner V2 write API (AES-ECB token writes), so it now advertises
    # write capabilities alongside the original read set.
    assert "monitoring" in whatsminer.capabilities
    assert "pools-read" in whatsminer.capabilities
    assert "pools-rw" in whatsminer.capabilities
    assert "config-rw" in whatsminer.capabilities
    assert "power-control" in whatsminer.capabilities


def test_backend_metadata_does_not_fallback_for_unknown_firmware():
    metadata = get_backend_metadata(FirmwareType.UNKNOWN)

    assert metadata.backend_id == "unknown"
    assert metadata.capabilities == ()
    assert metadata.transports == ()


def test_miner_status():
    s = MinerStatus(hashrate_ghs=13500, accepted=100, rejected=2, temps=[65.0, 70.0])
    d = s.to_dict()
    assert d["hashrate_ghs"] == 13500
    assert d["accepted"] == 100
    assert len(d["temps"]) == 2


def test_pool_config():
    p = PoolConfig(url="stratum+tcp://pool:3333", worker="miner1", password="x")
    d = p.to_dict()
    assert d["url"] == "stratum+tcp://pool:3333"
    assert d["worker"] == "miner1"


# ── Credentials ──────────────────────────────────────────────────────────────

def test_all_credentials_not_empty():
    assert len(ALL_CREDENTIALS) >= 5


def test_get_credentials_with_password():
    creds = get_credentials(password="mypass")
    assert creds[0] == ("root", "mypass")


def test_get_credentials_firmware_specific():
    creds = get_credentials(FirmwareType.BRAIINSOS)
    assert ("root", "") in creds[:3]


def test_get_credentials_no_duplicates():
    creds = get_credentials(FirmwareType.STOCK_BITMAIN, password="root")
    assert len(creds) == len(set(creds))


# ── Network Parsing ──────────────────────────────────────────────────────────

def test_parse_cidr_24():
    ips = parse_network("192.168.1.0/24")
    assert len(ips) == 254
    assert "192.168.1.1" in ips
    assert "192.168.1.254" in ips
    assert "192.168.1.0" not in ips  # network addr
    assert "192.168.1.255" not in ips  # broadcast


def test_parse_cidr_28():
    ips = parse_network("10.0.0.0/28")
    assert len(ips) == 14


def test_parse_range_full():
    ips = parse_network("192.168.1.100-192.168.1.110")
    assert len(ips) == 11
    assert ips[0] == "192.168.1.100"
    assert ips[-1] == "192.168.1.110"


def test_parse_range_short():
    ips = parse_network("192.168.1.100-110")
    assert len(ips) == 11


def test_parse_single_ip():
    ips = parse_network("192.168.1.100")
    assert ips == ["192.168.1.100"]


# ── Target Resolution ────────────────────────────────────────────────────────

def test_resolve_single_ip():
    miners = resolve_targets(["192.168.1.100"])
    assert len(miners) == 1
    assert miners[0].ip == "192.168.1.100"


def test_resolve_range():
    miners = resolve_targets(["192.168.1.1-5"])
    assert len(miners) == 5


def test_resolve_dedup():
    miners = resolve_targets(["192.168.1.1", "192.168.1.1"])
    assert len(miners) == 1


def test_resolve_mixed():
    miners = resolve_targets(["192.168.1.1", "10.0.0.1-3"])
    assert len(miners) == 4


def test_run_batch_rejects_zero_concurrency():
    """A zero-permit semaphore would hang batch install/flash operations."""
    async def run_case():
        miners = [Miner(ip="192.168.1.100")]

        async def op(miner):
            return BatchResult(miner=miner, success=True)

        with pytest.raises(ValueError, match="concurrency must be >= 1"):
            await run_batch(miners, op, concurrency=0, show_progress=False)

    asyncio.run(run_case())
