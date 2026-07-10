# SPDX-License-Identifier: GPL-3.0-only

"""Loopback WhatsMiner BTMiner **V3** read-only server (length-prefixed :4433).

``MockBTMinerV3Server`` binds an ephemeral loopback port and speaks the exact
length-prefixed wire ``backends/whatsminer_v3.py::WhatsMinerV3Backend`` sends: a
4-byte little-endian length prefix followed by a JSON body, in BOTH directions.
It parses ``{"cmd": ..., "param": ...}`` requests, replies with the profile's
``{"code","when","msg","desc"}`` envelope, then closes. It deliberately does not
model authenticated writes: every ``set.*`` command returns a
write-api-disabled envelope (``code != 0``), so a research-preview V3 profile
can never be mistaken for a writable surface (fail-closed).
"""

from __future__ import annotations

import asyncio
import json
from typing import Optional

from dcent_toolbox.simulators.profiles import DeviceProfile


class MockBTMinerV3Server:
    """An asyncio loopback BTMiner-V3 (:4433) server for one ``DeviceProfile``.

    Each connection reads one length-prefixed request, writes one
    length-prefixed reply, and closes — the exact one-shot shape
    ``WhatsMinerV3Backend._send_framed`` uses. ``port`` is OS-assigned
    (ephemeral) by default so parallel tests never collide.
    """

    def __init__(
        self, profile: DeviceProfile, host: str = "127.0.0.1", port: int = 0,
    ) -> None:
        self.profile = profile
        self.host = host
        self._bind_port = port
        self.port: Optional[int] = None
        self.requests: list = []  # (cmd, full-request-dict) seen — for assertions
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> "MockBTMinerV3Server":
        self._server = await asyncio.start_server(self._handle, self.host, self._bind_port)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    async def __aenter__(self) -> "MockBTMinerV3Server":
        return await self.start()

    async def __aexit__(self, *exc) -> None:
        await self.stop()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr = await asyncio.wait_for(reader.readexactly(4), timeout=5.0)
            n = int.from_bytes(hdr, "little")
            # Guard against a bogus/huge length prefix (the backend caps at 8192).
            if n <= 0 or n > 8192:
                return
            body = await asyncio.wait_for(reader.readexactly(n), timeout=5.0)
            try:
                msg = json.loads(body.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                msg = {}
            if not isinstance(msg, dict):
                msg = {}
            cmd = str(msg.get("cmd", ""))
            self.requests.append((cmd, msg))
            reply = self.profile.btminer_v3_reply(msg)
            rsp = json.dumps(reply).encode("utf-8")
            writer.write(len(rsp).to_bytes(4, "little") + rsp)
            await writer.drain()
        except Exception:
            # A mock server must never raise into the test's event loop; a
            # malformed/short request (incl. asyncio.IncompleteReadError) just
            # gets no useful reply.
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass
