# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Unit tests for the shared CGMiner/BTMiner bounded read loop (REL-39).

``read_cgminer_response`` was extracted from the byte-identical read loops in
``backends/avalon.py`` (``_send_ascset_pipe``) and ``backends/whatsminer.py``
(``_send_raw``). These tests pin its load-bearing behaviours — full read to
EOF, the *soft* ``max_bytes`` bound, timeout-keeps-partial, and OSError
propagation — and confirm both backends still import and parse on top of it.
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.transport.cgminer_api import (
    MAX_RESPONSE_SIZE,
    read_cgminer_response,
)


def _run(coro):
    return asyncio.run(coro)


class ChunkReader:
    """Fake StreamReader yielding queued chunks, then EOF (empty bytes)."""

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.reads = 0

    async def read(self, n):
        self.reads += 1
        if self._chunks:
            return self._chunks.pop(0)
        return b""  # EOF


def test_reads_all_chunks_until_eof():
    reader = ChunkReader([b"hello ", b"world", b"!"])
    data = _run(read_cgminer_response(reader, timeout=1.0))
    assert data == b"hello world!"
    # 3 data reads + 1 EOF read that ends the loop.
    assert reader.reads == 4


def test_empty_reply_when_immediate_eof():
    reader = ChunkReader([])  # first read is already EOF
    data = _run(read_cgminer_response(reader, timeout=1.0))
    assert data == b""
    assert reader.reads == 1


def test_stops_at_max_bytes_soft_bound():
    # 100 KB available (100 x 1000B); cap at 4096.
    reader = ChunkReader([b"X" * 1000 for _ in range(100)])
    data = _run(read_cgminer_response(reader, timeout=1.0, max_bytes=4096))
    # Soft cap: loop exits once len(data) >= max_bytes. 5 x 1000B crosses 4096,
    # so it reads exactly 5 chunks (5000B) and stops — it does NOT drain all.
    assert len(data) == 5000
    assert reader.reads == 5
    assert len(reader._chunks) == 95  # 95 chunks left unread


def test_default_bound_is_max_response_size():
    # A single chunk larger than the default cap still returns whole (soft
    # bound), and the loop does not read a second time.
    reader = ChunkReader([b"Y" * (MAX_RESPONSE_SIZE + 10)])
    data = _run(read_cgminer_response(reader, timeout=1.0))
    assert len(data) == MAX_RESPONSE_SIZE + 10
    assert reader.reads == 1  # already >= cap after chunk 1 -> no 2nd read


class PartialThenHangReader:
    """Yields one chunk, then hangs so wait_for raises asyncio.TimeoutError."""

    def __init__(self, first):
        self.first = first
        self.reads = 0

    async def read(self, n):
        self.reads += 1
        if self.reads == 1:
            return self.first
        await asyncio.sleep(10)  # exceeds the test timeout -> TimeoutError
        return b"never"


def test_timeout_keeps_partial_data():
    reader = PartialThenHangReader(b"partial-reply")
    data = _run(read_cgminer_response(reader, timeout=0.05))
    # The 2nd-read timeout is swallowed; bytes read so far are returned.
    assert data == b"partial-reply"


class HangReader:
    """Hangs on the very first read -> TimeoutError before any bytes arrive."""

    async def read(self, n):
        await asyncio.sleep(10)
        return b"never"


def test_timeout_before_any_data_returns_empty():
    data = _run(read_cgminer_response(HangReader(), timeout=0.05))
    assert data == b""


def test_immediate_timeout_error_is_swallowed():
    # reader.read raising asyncio.TimeoutError directly propagates through
    # wait_for and is swallowed the same as a wait_for timeout.
    class TimeoutRaiser:
        async def read(self, n):
            raise asyncio.TimeoutError

    data = _run(read_cgminer_response(TimeoutRaiser(), timeout=1.0))
    assert data == b""


class RaisingReader:
    """Raises OSError on read -> must PROPAGATE (not be swallowed)."""

    async def read(self, n):
        raise OSError("connection reset")


def test_oserror_propagates_to_caller():
    # Each backend has its own OSError handling around the read; the helper
    # must NOT swallow it.
    with pytest.raises(OSError):
        _run(read_cgminer_response(RaisingReader(), timeout=1.0))


# --- backends still import + parse on top of the shared helper --------------

def test_avalon_backend_imports_and_parses():
    from dcent_toolbox.backends import avalon

    parsed = avalon._parse_plain_status_envelope(
        "STATUS=S,When=1,Code=119,Msg=ASC set OK|"
    )
    assert parsed == {
        "STATUS": [
            {"STATUS": "S", "When": "1", "Code": "119", "Msg": "ASC set OK"}
        ]
    }
    outcome = avalon._outcome_from_reply("reboot", parsed, contacted=True)
    assert outcome.status == avalon.OP_SUCCESS
    # The rewired transport routes through the shared helper.
    assert avalon.read_cgminer_response is read_cgminer_response


def test_whatsminer_backend_imports_and_parses():
    from dcent_toolbox.backends import whatsminer as wm

    outcome = wm.WhatsMinerBackend._classify_reply(
        {"STATUS": "S", "Msg": "ok"}, "reboot"
    )
    assert outcome.status == wm.OUTCOME_SUCCESS
    # Re-export kept: the existing size-cap test relies on wm.MAX_RESPONSE_SIZE.
    assert wm.MAX_RESPONSE_SIZE == MAX_RESPONSE_SIZE
    assert wm.read_cgminer_response is read_cgminer_response
