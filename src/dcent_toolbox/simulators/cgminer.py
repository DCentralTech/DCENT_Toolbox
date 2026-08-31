# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Loopback CGMiner JSON-RPC server — a real socket a real transport talks to.

``MockCgminerServer`` binds an ephemeral port on 127.0.0.1 and speaks the exact
one-command-per-connection wire ``transport.cgminer_api`` sends: read a
``{"command": ..., "parameter": ...}`` JSON request, write the profile's JSON
reply, close the socket (the client reads until EOF). Because it binds loopback,
the conftest REL-40 guard permits it, so the *real* ``get_summary`` /
``cgminer_write`` / vendor-backend code path runs end to end against it — no
monkeypatching of the transport, no per-test double that can drift from the wire
format.
"""

from __future__ import annotations

import asyncio
import json
from typing import Optional

from dcent_toolbox.simulators.profiles import DeviceProfile


class MockCgminerServer:
    """An asyncio loopback CGMiner-4028 server for one :class:`DeviceProfile`.

    Use as an async context manager::

        async with MockCgminerServer(profile) as srv:
            data = await get_summary(srv.host, port=srv.port)

    ``host``/``port`` are populated once started (``port`` is an OS-assigned
    ephemeral port so parallel tests never collide).
    """

    def __init__(
        self,
        profile: DeviceProfile,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.profile = profile
        self.host = host
        # 0 → OS-assigned ephemeral port (the test default, so parallel tests
        # never collide). A fixed port is used by ``dcent simulate`` so a real
        # ``dcent info``/``accept`` can be pointed at a known address.
        self._bind_port = port
        self.port: Optional[int] = None
        self.requests: list = []  # (command, parameter) seen — for assertions
        self._server: Optional[asyncio.AbstractServer] = None

    async def start(self) -> "MockCgminerServer":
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

    async def __aenter__(self) -> "MockCgminerServer":
        return await self.start()

    async def __aexit__(self, *exc) -> None:
        await self.stop()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(65536), timeout=5.0)
            text = raw.decode("utf-8", errors="replace").rstrip("\x00").strip()
            command = ""
            parameter: Optional[str] = None
            if text.startswith("{"):
                # JSON form: {"command": "version", "parameter": ""}. Byte-for-byte
                # the original read/write path — the JSON branch is unchanged.
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    msg = {}
                if isinstance(msg, dict):
                    command = str(msg.get("command", ""))
                    parameter = msg.get("parameter")
            elif "|" in text:
                # Avalon ascset pipe wire:
                # "ascset|0,setpool,user,webpass,url,worker,poolpass" (the exact
                # form backends/avalon.py::_send_ascset_pipe writes). Additive;
                # the JSON path above is untouched.
                verb, _, param = text.partition("|")
                command = verb.strip()
                parameter = param
            self.requests.append((command, parameter))
            reply = self.profile.cgminer_reply(command, parameter)
            writer.write(json.dumps(reply).encode())
            await writer.drain()
        except Exception:
            # A mock server must never raise into the test's event loop; a
            # malformed request just gets no useful reply.
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass
