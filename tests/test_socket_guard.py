"""Self-tests for the REL-40 outbound-TCP socket guard (tests/conftest.py).

The guard exists so the offline suite can NEVER contact a real miner —
there was a documented past live-miner hang (paramiko `sock.connect` to
an offline miner IP inside a thread-pool executor). These tests prove the
guard (a) blocks a non-loopback TCP connect BEFORE any packet leaves,
(b) still allows loopback, (c) leaves UDP untouched (the route-selector
local-IP trick + UDP listeners must keep working), and (d) can be opted
out per-test with `@pytest.mark.allow_socket`.
"""
from __future__ import annotations

import socket

import pytest


# TEST-NET-1 (RFC 5737) — a documentation/blackhole address that is never
# routed. The guard rejects it BEFORE calling the real connect, so tests
# that expect the block never actually touch the network.
_NON_LOOPBACK = ("192.0.2.1", 9)


def test_guard_blocks_non_loopback_tcp_connect():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(RuntimeError) as exc:
            s.connect(_NON_LOOPBACK)
        # The error must name the offending host and point at the opt-out.
        assert "192.0.2.1" in str(exc.value)
        assert "allow_socket" in str(exc.value)
    finally:
        s.close()


def test_guard_blocks_non_loopback_tcp_connect_ex():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(RuntimeError):
            s.connect_ex(_NON_LOOPBACK)
    finally:
        s.close()


def test_guard_allows_loopback_tcp_connect():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client.settimeout(2)
        # Loopback must NOT be blocked by the guard.
        client.connect(("127.0.0.1", port))
        conn, _addr = server.accept()
        conn.close()
    finally:
        client.close()
        server.close()


def test_guard_leaves_udp_untouched():
    # UDP `connect` only selects a route (no packet is sent); the guard is
    # TCP-scoped and must not block it.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(_NON_LOOPBACK)
    except RuntimeError:  # pragma: no cover - would be a guard bug
        pytest.fail("guard must not block a UDP connect")
    except OSError:
        pass  # any OS-level quirk is fine; we only assert the guard didn't fire
    finally:
        s.close()


@pytest.mark.allow_socket
def test_allow_socket_marker_disables_guard():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.2)
    try:
        # With the guard disabled by the marker, the connect reaches the
        # REAL socket and fails with an OS-level error (timeout / refused /
        # unreachable) — NOT the guard's RuntimeError.
        with pytest.raises(OSError):
            s.connect(_NON_LOOPBACK)
    finally:
        s.close()
