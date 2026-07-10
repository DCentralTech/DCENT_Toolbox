# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Device simulators — reduce hardware validation to connect → run → PASS/FAIL.

When a live miner is unavailable (which is almost always, for most contributors
and CI), this package stands one up in-process. A :class:`DeviceProfile` is one
coherent description of a fake miner; :class:`MockMinerDevice` turns it into
running loopback CGMiner, BTMiner, and AxeOS servers (real sockets the *real*
transport code connects to) plus an SSH-session double. Profiles are seeded from the board
catalog, so "simulate a new board" is one profile row, not new plumbing.

Typical use in a test::

    from dcent_toolbox.simulators import MockMinerDevice, default_profile
    from dcent_toolbox.transport.cgminer_api import get_summary

    async with MockMinerDevice(default_profile("am1-s9")) as dev:
        summary = await get_summary(dev.cgminer_host, port=dev.cgminer_port)
        assert summary["SUMMARY"][0]["GHS 5s"] > 0

Dialect scope: the CGMiner server models the **Bitmain/Avalon read-only
CGMiner** dialect (``{"command": ...}`` requests, list-of-object ``STATUS``,
uppercase list payload keys), the BTMiner server models Whatsminer V2 plaintext
reads (``{"cmd": ...}`` / string ``STATUS`` / ``Msg``-nested), the BTMiner **V3**
server (:mod:`.btminer_v3`) models the length-prefixed :4433 wire
(4-byte-LE length + JSON ``{"cmd","param"}`` request / ``{"code","when","msg",
"desc"}`` reply, read-only, ``set.*`` fail-closed), and the AxeOS HTTP surface
models Bitaxe. The CGMiner server ALSO now models the Avalon/Canaan ``ascset|``
pipe wire (``ascset|0,setpool,...`` request; STATUS Code 119 accept / 120 refuse)
so the real Avalon structured-write path can run over a loopback socket; shipped
Avalon profiles stay read-only (writable Avalon variants are constructed
per-test via :func:`dataclasses.replace`). The V3 profile is a standalone
factory (:func:`~dcent_toolbox.simulators.profiles.whatsminer_v3_profile`), NOT
a seeded default. Bracketed ``MM ID`` telemetry remains out of scope.
"""

from __future__ import annotations

from dcent_toolbox.simulators.axeos_http import MockAxeOSServer
from dcent_toolbox.simulators.btminer import MockBTMinerServer
from dcent_toolbox.simulators.btminer_v3 import MockBTMinerV3Server
from dcent_toolbox.simulators.cgminer import MockCgminerServer
from dcent_toolbox.simulators.mock_device import MockMinerDevice, SimSSHSession
from dcent_toolbox.simulators.profiles import (
    DeviceProfile,
    PoolLine,
    build_default_profiles,
    default_profile,
    whatsminer_v3_profile,
)
from dcent_toolbox.simulators.ssh import SimSSHCommand

__all__ = [
    "DeviceProfile",
    "PoolLine",
    "MockCgminerServer",
    "MockBTMinerServer",
    "MockBTMinerV3Server",
    "MockAxeOSServer",
    "MockMinerDevice",
    "SimSSHSession",
    "SimSSHCommand",
    "build_default_profiles",
    "default_profile",
    "whatsminer_v3_profile",
]
