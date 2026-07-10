# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""MockMinerDevice — one coherent simulated miner across every transport.

Ties a :class:`DeviceProfile` to the running loopback CGMiner + BTMiner + AxeOS servers
and an SSH-session double, so a single ``async with MockMinerDevice(profile)``
gives a test everything it needs to drive the toolbox against a simulated unit:

    async with MockMinerDevice(profile) as dev:
        v = await get_version(dev.cgminer_host, port=dev.cgminer_port)   # real socket
        info = httpx.get(f"{dev.http_base}/api/system/info").json()      # real socket
        rc, out = await dev.ssh_session.exec_command("... gather ...")   # transcript

Every answer derives from the one profile, so the device cannot contradict
itself. Only the transports the profile declares are started; the others report
``None`` / unreachable, which is exactly how a real single-protocol device
(e.g. a Bitaxe: HTTP only) presents.
"""

from __future__ import annotations

from typing import Optional

from dcent_toolbox.simulators.axeos_http import MockAxeOSServer
from dcent_toolbox.simulators.btminer import MockBTMinerServer
from dcent_toolbox.simulators.btminer_v3 import MockBTMinerV3Server
from dcent_toolbox.simulators.cgminer import MockCgminerServer
from dcent_toolbox.simulators.profiles import DeviceProfile


class SimSSHSession:
    """Profile-backed SSH-session double (duck-typed to the installer surface).

    Answers ``exec_command`` from a command-substring transcript (longest-prefix
    match); anything unmatched falls back to the profile's GATHER_STATE stdout,
    so ``preflight.parse_miner_state`` gets a coherent recon block for free.
    ``fail_substr`` forces a failed answer for a chosen command so failure paths
    are testable.
    """

    def __init__(
        self,
        profile: DeviceProfile,
        *,
        transcript: Optional[dict] = None,
        fail_substr: Optional[str] = None,
        fail_answer: tuple = (1, ""),
    ) -> None:
        self.profile = profile
        self.transcript = dict(transcript or {})
        self.user = profile.ssh_user
        self.password = profile.ssh_password
        self._fail_substr = fail_substr
        self._fail_answer = fail_answer
        self.commands: list = []
        self.uploaded: list = []
        self.closed = False
        self._connected = True

    async def connect(self) -> None:
        return None

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644) -> None:
        self.uploaded.append((data, remote_path, mode))

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        self.commands.append(cmd)
        if self._fail_substr is not None and self._fail_substr in cmd:
            return self._fail_answer
        best_key = ""
        for key in self.transcript:
            if key in cmd and len(key) > len(best_key):
                best_key = key
        if best_key:
            return self.transcript[best_key]
        # Default: the profile's coherent GATHER_STATE recon block.
        return (0, self.profile.gather_stdout())

    def close(self) -> None:
        self.closed = True

    @property
    def is_connected(self) -> bool:
        return self._connected


class MockMinerDevice:
    """A running, multi-transport simulated miner for one :class:`DeviceProfile`."""

    def __init__(self, profile: DeviceProfile, host: str = "127.0.0.1") -> None:
        self.profile = profile
        self.host = host
        self.ip = host
        self._cgminer: Optional[MockCgminerServer] = None
        self._btminer: Optional[MockBTMinerServer] = None
        self._btminer_v3: Optional[MockBTMinerV3Server] = None
        self._axeos: Optional[MockAxeOSServer] = None
        self.ssh_session: Optional[SimSSHSession] = None

    async def start(self) -> "MockMinerDevice":
        # If any transport fails to start, roll back the ones already started so
        # a partial init never leaks a bound socket / server thread. stop() is
        # idempotent, so this is safe even on the first transport.
        try:
            if self.profile.speaks_cgminer:
                self._cgminer = await MockCgminerServer(self.profile, self.host).start()
            if self.profile.speaks_btminer:
                self._btminer = await MockBTMinerServer(self.profile, self.host).start()
            if self.profile.speaks_btminer_v3:
                self._btminer_v3 = await MockBTMinerV3Server(self.profile, self.host).start()
            if self.profile.speaks_axeos:
                self._axeos = MockAxeOSServer(self.profile, self.host).start()
            if self.profile.speaks_ssh:
                self.ssh_session = SimSSHSession(self.profile)
        except BaseException:
            await self.stop()
            raise
        return self

    async def stop(self) -> None:
        if self._cgminer is not None:
            await self._cgminer.stop()
            self._cgminer = None
        if self._btminer is not None:
            await self._btminer.stop()
            self._btminer = None
        if self._btminer_v3 is not None:
            await self._btminer_v3.stop()
            self._btminer_v3 = None
        if self._axeos is not None:
            self._axeos.stop()
            self._axeos = None
        self.ssh_session = None

    async def __aenter__(self) -> "MockMinerDevice":
        return await self.start()

    async def __aexit__(self, *exc) -> None:
        await self.stop()

    # ── transport endpoints (None when the device doesn't speak it) ────
    @property
    def cgminer_host(self) -> Optional[str]:
        return self.host if self._cgminer is not None else None

    @property
    def cgminer_port(self) -> Optional[int]:
        return self._cgminer.port if self._cgminer is not None else None

    @property
    def btminer_host(self) -> Optional[str]:
        return self.host if self._btminer is not None else None

    @property
    def btminer_port(self) -> Optional[int]:
        return self._btminer.port if self._btminer is not None else None

    @property
    def btminer_v3_host(self) -> Optional[str]:
        return self.host if self._btminer_v3 is not None else None

    @property
    def btminer_v3_port(self) -> Optional[int]:
        return self._btminer_v3.port if self._btminer_v3 is not None else None

    @property
    def http_base(self) -> Optional[str]:
        return self._axeos.base_url if self._axeos is not None else None

    @property
    def http_authority(self) -> Optional[str]:
        """``host:port`` for the AxeOS server, or ``None``.

        HTTP-based backends/detector build ``http://{miner.ip}/...`` from
        ``miner.ip`` and cannot take a separate port, so point them at the sim
        by setting ``Miner(ip=dev.http_authority)`` — the port rides in the
        authority and the URL still resolves to the loopback server.
        """
        return f"{self.host}:{self._axeos.port}" if self._axeos is not None else None

    @property
    def open_ports(self) -> list:
        ports = []
        if self._cgminer is not None:
            ports.append(self.cgminer_port)
        if self._btminer is not None:
            ports.append(self.btminer_port)
        if self._btminer_v3 is not None:
            ports.append(self.btminer_v3_port)
        if self._axeos is not None:
            ports.append(self._axeos.port)
        if self.ssh_session is not None:
            ports.append(22)
        return ports
