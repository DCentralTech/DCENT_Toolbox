# SPDX-License-Identifier: GPL-3.0-only

"""Loopback Whatsminer BTMiner read-only server.

``MockBTMinerServer`` binds an ephemeral loopback port and speaks the plaintext
BTMiner read shape: one JSON object per connection, ``{"cmd": "summary"}``,
reply JSON, then close. It deliberately does not model encrypted writes; the
profile returns a write-API-disabled envelope for privileged commands.
"""

from __future__ import annotations

import asyncio
import json
from typing import Optional

from dcent_toolbox.simulators.profiles import DeviceProfile


class MockBTMinerServer:
    """An asyncio loopback BTMiner-4028 server for one ``DeviceProfile``."""

    def __init__(
        self, profile: DeviceProfile, host: str = "127.0.0.1", port: int = 0,
    ) -> None:
        self.profile = profile
        self.host = host
        self._bind_port = port
        self.port: Optional[int] = None
        self.requests: list = []
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> "MockBTMinerServer":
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

    async def __aenter__(self) -> "MockBTMinerServer":
        return await self.start()

    async def __aexit__(self, *exc) -> None:
        await self.stop()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(65536), timeout=5.0)
            text = raw.decode("utf-8", errors="replace").rstrip("\x00").strip()
            try:
                msg = json.loads(text) if text else {}
            except json.JSONDecodeError:
                msg = {}
            command = str(msg.get("cmd", "")) if isinstance(msg, dict) else ""
            self.requests.append((command, msg if isinstance(msg, dict) else {}))
            reply = self.profile.btminer_reply(command)
            writer.write(json.dumps(reply).encode())
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass
