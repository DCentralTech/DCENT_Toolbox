# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Multi-vendor IP-report broadcast discovery (W1-D).

Feeds one synthesized datagram per vendor into ``parse_report`` on that
vendor's canonical UDP port and asserts the parse. Also covers the
``resolve_vendor_ports`` CLI resolver, the multi-port listener, and the
per-port bind-failure non-fatal behaviour.

All payloads are *synthesized* to the wire formats reverse-engineered in
``bitcap-ipr`` (GPL-3.0) — no live network, no real capture bytes.
"""

from __future__ import annotations

import asyncio
import json
import socket
import zlib

import pytest

from dcent_toolbox.core import ip_reporter
from dcent_toolbox.core.ip_reporter import (
    ALL_VENDOR_PORTS,
    DEFAULT_PORTS,
    PORT_VENDORS,
    VENDOR_PORTS,
    listen_for_ip_reports,
    parse_report,
    resolve_vendor_ports,
)


def _free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _sealminer_datagram() -> bytes:
    """A faithful zlib-compressed 7-object Sealminer wire payload."""
    objs = [
        {"a": 1},
        {
            "MAC": "AA:BB:CC:DD:EE:11",
            "Type": "SealMiner A2",
            "Firmware": "1.0.0",
            "MainBoardSN": "SNSEAL123",
        },
        {"IPV4": "203.0.113.18"},
        {"IPV4": "203.0.113.18"},
        {},
        {},
        {},
    ]
    raw = b"".join(json.dumps(o).encode() + b"\x00" for o in objs)
    return zlib.compress(raw)


# --------------------------------------------------------------------------- #
# Per-vendor payload parsing (unit level, no sockets)
# --------------------------------------------------------------------------- #


def test_bitmain_common_two_field_arity():
    # The canonical "common" format is 2-field "<ip>,<mac>".
    r = parse_report("203.0.113.110", b"203.0.113.110,AA:BB:CC:DD:EE:66", port=14235)
    assert r.vendor == "bitmain"
    assert r.source == "bitmain"
    assert r.ip == "203.0.113.110"  # source authoritative
    assert r.mac == "aa:bb:cc:dd:ee:66"
    assert r.model is None


def test_bitmain_common_three_field_arity_unchanged():
    # DCENT_OS / stock ipreport emit "<model>,<ip>,<mac>".
    r = parse_report(
        "203.0.113.111", b"Antminer S19,203.0.113.111,AA:BB:CC:DD:EE:77", port=14235
    )
    assert r.vendor == "bitmain"
    assert r.model == "Antminer S19"
    assert r.mac == "aa:bb:cc:dd:ee:77"


def test_dcent_extended_json_port_14237_unchanged():
    payload = json.dumps(
        {
            "model": "Antminer S19j Pro",
            "hostname": "rig01",
            "ip": "203.0.113.79",
            "mac": "AA:BB:CC:DD:EE:02",
            "firmware": "dcentos",
        }
    ).encode()
    r = parse_report("203.0.113.79", payload, port=14237)
    assert r.source == "dcent"
    assert r.model == "Antminer S19j Pro"
    assert r.hostname == "rig01"
    assert r.firmware == "dcentos"
    assert r.mac == "aa:bb:cc:dd:ee:02"


def test_iceriver_addr_payload():
    r = parse_report("203.0.113.100", b"addr:203.0.113.100", port=11503)
    assert r.vendor == "iceriver"
    assert r.ip == "203.0.113.100"  # source authoritative; no MAC in payload
    assert r.mac is None


def test_whatsminer_ip_mac_payload():
    r = parse_report("203.0.113.90", b"IP:203.0.113.90MAC:AA:BB:CC:DD:EE:55", port=8888)
    assert r.vendor == "whatsminer"
    assert r.ip == "203.0.113.90"
    assert r.mac == "aa:bb:cc:dd:ee:55"


def test_goldshell_json_payload():
    payload = json.dumps(
        {
            "version": "1.2",
            "ip": "203.0.113.80",
            "dhcp": "1",
            "model": "KD Box II",
            "ctrlsn": "C1",
            "mac": "AA:BB:CC:DD:EE:44",
            "mask": "255.255.255.0",
            "gateway": "203.0.113.1",
            "boxsn": "BOX123",
        }
    ).encode()
    r = parse_report("203.0.113.80", payload, port=1314)
    assert r.vendor == "goldshell"
    assert r.mac == "aa:bb:cc:dd:ee:44"
    assert r.model == "KD Box II"
    assert r.serial == "BOX123"


def test_sealminer_zlib_payload():
    r = parse_report("203.0.113.18", _sealminer_datagram(), port=18650)
    assert r.vendor == "sealminer"
    assert r.ip == "203.0.113.18"  # source authoritative
    assert r.mac == "aa:bb:cc:dd:ee:11"
    assert r.model == "SealMiner A2"
    assert r.firmware == "1.0.0"
    assert r.serial == "SNSEAL123"


def test_elphapex_source_ip_fallback():
    # Payload carries no address at all; IP MUST come from the datagram src.
    r = parse_report("203.0.113.42", b"DG_IPREPORT_ONLY", port=9999)
    assert r.vendor == "elphapex"
    assert r.ip == "203.0.113.42"
    assert r.mac is None


def test_auradine_json_payload():
    payload = json.dumps(
        {
            "command": "ip_report",
            "SerialNo": "AUR123",
            "ip": "203.0.113.50",
            "mac": "AA:BB:CC:DD:EE:22",
            "model": "AT2860",
            "version": "1.2.3",
            "hostname": "aura01",
            "InternalType": "teraflex",
        }
    ).encode()
    r = parse_report("203.0.113.50", payload, port=12345)
    assert r.vendor == "auradine"
    assert r.mac == "aa:bb:cc:dd:ee:22"
    assert r.model == "AT2860"
    assert r.serial == "AUR123"
    assert r.firmware == "1.2.3"
    assert r.hostname == "aura01"


def test_ipollo_bracketed_payload():
    payload = b"IP Addr:[203.0.113.60]  MAC Addr:[AA:BB:CC:DD:EE:33]"
    r = parse_report("203.0.113.60", payload, port=54321)
    assert r.vendor == "ipollo"
    assert r.mac == "aa:bb:cc:dd:ee:33"


def test_hivegpu_payload():
    r = parse_report("203.0.113.70", b"HiveOS 203.0.113.70", port=42069)
    assert r.vendor == "hivegpu"
    assert r.ip == "203.0.113.70"
    assert r.mac is None


def test_unknown_port_falls_back_to_bitmain_common():
    # A datagram on an unrecognised port keeps the historical behaviour.
    r = parse_report("203.0.113.5", b"203.0.113.5,AA:BB:CC:DD:EE:99", port=40000)
    assert r.mac == "aa:bb:cc:dd:ee:99"


def test_sealminer_garbage_does_not_raise():
    r = parse_report("203.0.113.18", b"not-zlib-at-all", port=18650)
    assert r.vendor == "sealminer"
    assert r.ip == "203.0.113.18"


# --------------------------------------------------------------------------- #
# resolve_vendor_ports (CLI selection resolver)
# --------------------------------------------------------------------------- #


def test_resolve_default_is_bitmain_and_dcent():
    assert resolve_vendor_ports(None) == DEFAULT_PORTS


def test_resolve_all_returns_every_port():
    assert resolve_vendor_ports(None, all_vendors=True) == ALL_VENDOR_PORTS
    # every canonical vendor port is present
    for port in PORT_VENDORS:
        assert port in ALL_VENDOR_PORTS


def test_resolve_vendor_names_and_aliases():
    assert resolve_vendor_ports("whatsminer") == (8888,)
    assert resolve_vendor_ports("antminer") == (14235,)  # bitmain alias
    assert resolve_vendor_ports("volcminer") == (14235,)
    assert resolve_vendor_ports("dcentos") == (14237,)


def test_resolve_mixed_names_and_raw_ports_dedup():
    got = resolve_vendor_ports("whatsminer,goldshell,8888,18650")
    # 8888 == whatsminer, so it dedups to 3 unique ports, order preserved.
    assert got == (8888, 1314, 18650)


def test_resolve_unknown_vendor_raises_value_error():
    with pytest.raises(ValueError) as ei:
        resolve_vendor_ports("whatsminer,frobnicator")
    assert "frobnicator" in str(ei.value)


def test_resolve_explicit_single_port():
    assert resolve_vendor_ports(None, port=12345) == (12345,)


def test_resolve_all_beats_vendors_and_port():
    assert resolve_vendor_ports("whatsminer", all_vendors=True, port=999) == (
        ALL_VENDOR_PORTS
    )


def test_every_vendor_port_has_a_parser():
    from dcent_toolbox.core.ip_reporter import _VENDOR_PARSERS

    for vendor in PORT_VENDORS.values():
        assert vendor in _VENDOR_PARSERS
    # And every VENDOR_PORTS alias points at a known port.
    for port in VENDOR_PORTS.values():
        assert port in PORT_VENDORS


# --------------------------------------------------------------------------- #
# Multi-port listener + non-fatal bind failure
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_listener_binds_multiple_ports():
    p1 = _free_udp_port()
    p2 = _free_udp_port()

    async def _send_soon():
        await asyncio.sleep(0.2)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"203.0.113.201,AA:BB:CC:DD:EE:01", ("127.0.0.1", p1))
        s.sendto(b"203.0.113.202,AA:BB:CC:DD:EE:02", ("127.0.0.1", p2))
        s.close()

    send = asyncio.create_task(_send_soon())
    # Both datagrams share the 127.0.0.1 source, so disable source-IP
    # dedupe to prove *both* bound ports delivered to their sinks.
    reports = await listen_for_ip_reports(1.0, ports=(p1, p2), dedupe=False)
    await send

    macs = {r.mac for r in reports}
    assert macs == {"aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"}


@pytest.mark.asyncio
async def test_listener_bind_failure_is_non_fatal(monkeypatch):
    good = _free_udp_port()
    bad = _free_udp_port()

    real_make = ip_reporter._make_listen_socket

    def _flaky(port: int) -> socket.socket:
        if port == bad:
            raise OSError("simulated bind failure")
        return real_make(port)

    monkeypatch.setattr(ip_reporter, "_make_listen_socket", _flaky)

    async def _send_soon():
        await asyncio.sleep(0.2)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"203.0.113.210,AA:BB:CC:DD:EE:aa", ("127.0.0.1", good))
        s.close()

    send = asyncio.create_task(_send_soon())
    # bad port raises internally but the good one still binds + catches.
    reports = await listen_for_ip_reports(1.0, ports=(bad, good))
    await send

    assert [r.mac for r in reports] == ["aa:bb:cc:dd:ee:aa"]


@pytest.mark.asyncio
async def test_listener_all_ports_fail_raises(monkeypatch):
    def _always_fail(port: int) -> socket.socket:
        raise OSError("no bind for you")

    monkeypatch.setattr(ip_reporter, "_make_listen_socket", _always_fail)

    with pytest.raises(OSError):
        await listen_for_ip_reports(0.2, ports=(_free_udp_port(),))
