"""Tests for the toolbox-side IP Reporter LISTENER.

(The firmware-side sender is covered by ``test_ip_reporter.py``.)
"""

import asyncio
import json
import socket

import pytest

from dcent_toolbox.core.ip_reporter import (
    IpReport,
    listen_for_ip_reports,
    parse_mac,
    parse_payload_ip,
    parse_report,
)


def _free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_parse_mac_variants():
    assert parse_mac(b"AA:BB:CC:DD:EE:FF") == "aa:bb:cc:dd:ee:ff"
    assert parse_mac(b"Antminer,203.0.113.5,11-22-33-44-55-66") == "11:22:33:44:55:66"
    assert parse_mac(b"no mac here") is None


def test_parse_payload_ip():
    assert parse_payload_ip(b"ip:203.0.113.79 done") == "203.0.113.79"
    assert parse_payload_ip(b"nope") is None


def test_parse_bitmain_wire_format():
    r = parse_report("203.0.113.79", b"Antminer S19j Pro,203.0.113.79,AA:BB:CC:DD:EE:01")
    assert r.ip == "203.0.113.79"  # source IP authoritative
    assert r.model == "Antminer S19j Pro"
    assert r.mac == "aa:bb:cc:dd:ee:01"
    assert r.source == "bitmain"


def test_parse_dcent_extended_json():
    payload = json.dumps({
        "model": "Antminer S19j Pro",
        "hostname": "rig01",
        "ip": "203.0.113.79",
        "mac": "AA:BB:CC:DD:EE:02",
        "firmware": "dcentos",
    }).encode()
    r = parse_report("203.0.113.79", payload, port=14237)
    assert r.source == "dcent"
    assert r.model == "Antminer S19j Pro"
    assert r.hostname == "rig01"
    assert r.firmware == "dcentos"
    assert r.mac == "aa:bb:cc:dd:ee:02"


def test_ipreport_to_dict_shape():
    d = IpReport(ip="203.0.113.79", model="S21", source="dcent").to_dict()
    assert d["ip"] == "203.0.113.79"
    assert d["model"] == "S21"
    assert set(d) >= {"ip", "mac", "model", "firmware", "source", "received_at"}


@pytest.mark.asyncio
async def test_listener_catches_bitmain_broadcast_on_loopback():
    port = _free_udp_port()

    async def _send_soon():
        await asyncio.sleep(0.2)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"Antminer S19j Pro,203.0.113.79,de:ad:be:ef:00:01", ("127.0.0.1", port))
        s.close()

    send_task = asyncio.create_task(_send_soon())
    reports = await listen_for_ip_reports(1.0, port=port)
    await send_task

    assert len(reports) == 1
    assert reports[0].ip == "127.0.0.1"  # authoritative source
    assert reports[0].model == "Antminer S19j Pro"
    assert reports[0].mac == "de:ad:be:ef:00:01"


@pytest.mark.asyncio
async def test_listener_dedupes_same_source():
    port = _free_udp_port()

    async def _spam():
        await asyncio.sleep(0.15)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(3):
            s.sendto(b"ping", ("127.0.0.1", port))
        s.close()

    spam = asyncio.create_task(_spam())
    reports = await listen_for_ip_reports(0.8, port=port, dedupe=True)
    await spam

    assert len(reports) == 1
    assert reports[0].ip == "127.0.0.1"
