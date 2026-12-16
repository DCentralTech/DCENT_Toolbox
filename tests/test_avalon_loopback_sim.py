# SPDX-License-Identifier: GPL-3.0-only
"""NF-10: Avalon ``ascset`` pipe-wire loopback simulator.

Drives the REAL Avalon structured-write path (``encode_* -> _send_ascset_pipe
-> _outcome_from_reply -> OpOutcome``) end-to-end over a real loopback socket,
proving the ``ascset|0,...`` pipe wire and the Avalon STATUS codes (119 accept /
120 refuse) that the backend keys on — previously exercised only against
monkeypatched fake sockets.

The test drives ``avalon._send_ascset_pipe`` / ``_outcome_from_reply`` directly
(same seam ``test_avalon_backend.py`` imports) with ``port=srv.port``, because
``AvalonBackend`` hardcodes ``AVALON_API_PORT = 4028`` with no per-call port
injection — the same precedent test_simulators.py uses for ``cgminer_write``.
Shipped Avalon profiles are read-only; a writable variant is constructed
per-test via :func:`dataclasses.replace` (shipped profiles stay fail-closed).
Loopback 127.0.0.1 binds are permitted by the conftest REL-40 guard.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from dcent_toolbox.backends import avalon
from dcent_toolbox.core.board_catalog import install_target_state_for_board_target, lookup_by_model
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.simulators import MockCgminerServer, default_profile
from dcent_toolbox.simulators.profiles import DeviceProfile
from dcent_toolbox.transport.cgminer_api import cgminer_command, get_version


def _writable_avalon() -> DeviceProfile:
    """A writable Avalon-Q profile (shipped avalon-q-k230 is read-only)."""
    return replace(
        default_profile("avalon-q-k230"),
        key="avalon-q-writable",
        read_only_cgminer=False,
    )


@pytest.mark.asyncio
async def test_ascset_setpool_accepted_over_loopback():
    async with MockCgminerServer(_writable_avalon()) as srv:
        line = avalon.encode_setpool(
            "root",
            "root",
            "stratum+tcp://solo.ckpool.org:3333",
            "bc1q.sim",
            "x",
        )
        contacted, reply = await avalon._send_ascset_pipe(srv.host, line, port=srv.port)
        outcome = avalon._outcome_from_reply("set_pools", reply, contacted=contacted)
        requests = list(srv.requests)

    assert contacted is True
    # Proves the Code=119 branch runs over a real socket, not the S/I fallback.
    assert outcome.status == avalon.OP_SUCCESS
    assert outcome.device_contact is True
    # The ascset echo the sim recorded from the pipe wire.
    assert (
        "ascset",
        "0,setpool,root,root,stratum+tcp://solo.ckpool.org:3333,bc1q.sim,x",
    ) in requests


@pytest.mark.asyncio
async def test_ascset_reboot_and_workmode_accepted_over_loopback():
    async with MockCgminerServer(_writable_avalon()) as srv:
        c1, r1 = await avalon._send_ascset_pipe(srv.host, avalon.encode_reboot(), port=srv.port)
        c2, r2 = await avalon._send_ascset_pipe(srv.host, avalon.encode_workmode(1), port=srv.port)
        o1 = avalon._outcome_from_reply("reboot", r1, contacted=c1)
        o2 = avalon._outcome_from_reply("set_workmode", r2, contacted=c2)
        requests = list(srv.requests)

    assert o1.status == avalon.OP_SUCCESS
    assert o2.status == avalon.OP_SUCCESS
    assert ("ascset", "0,reboot,0") in requests
    assert ("ascset", "0,workmode,1") in requests


@pytest.mark.asyncio
async def test_ascset_refused_on_read_only_avalon_profile():
    # The SHIPPED avalon-q-k230 profile is read-only → the ascset write must be
    # refused with Code=120 (fail-closed), proving the backend's refuse branch.
    async with MockCgminerServer(default_profile("avalon-q-k230")) as srv:
        line = avalon.encode_setpool(
            "root",
            "root",
            "stratum+tcp://solo.ckpool.org:3333",
            "bc1q.sim",
            "x",
        )
        contacted, reply = await avalon._send_ascset_pipe(srv.host, line, port=srv.port)
        outcome = avalon._outcome_from_reply("set_pools", reply, contacted=contacted)

    assert outcome.status == avalon.OP_API_NOT_ALLOWED
    assert outcome.device_contact is True


@pytest.mark.parametrize(("target", "prod", "model", "hwtype", "build", "stats_key"), [
    ("avalon-q-k230", "Avalon Q", "Q", "Q_MM1v1_X1", "25052801_14a19a2", "MM ID0:Summary"),
    ("avalon-mini3", "Avalon Mini3", "Mini3", "M_MM1v1_X1", "25061801_6cfb09a", "MM ID0"),
])
@pytest.mark.asyncio
async def test_canaan_stock_loopback_model_identity_stays_read_only(
    monkeypatch, target, prod, model, hwtype, build, stats_key,
):
    async with MockCgminerServer(default_profile(target)) as srv:
        reply = await get_version(srv.host, port=srv.port)
        assert reply is not None
        row = reply["VERSION"][0]
        assert (row["PROD"], row["MODEL"], row["HWTYPE"], row["SWTYPE"]) == (
            prod, model, hwtype, "MM319",
        )
        assert row["CGVERSION"] == build and "BMMiner" not in row
        stats = await cgminer_command(srv.host, "estats", port=srv.port)
        assert stats_key in stats["STATS"][0]

        monkeypatch.setattr(avalon, "AVALON_API_PORT", srv.port)
        backend = avalon.AvalonBackend()
        miner = await backend.get_info(Miner(ip=srv.host))
        assert lookup_by_model(miner.model).board_target == target
        assert not backend._uses_sdk(miner)
        assert install_target_state_for_board_target(target) == "disabled_coming_later"
        status = await backend.get_status(miner)
        assert status.accepted == 0 and status.hashrate_ghs == 0
        assert status.boards == [{"id": stats_key.removesuffix(":Summary"), "hashrate_ghs": 0.0}]
        assert ("estats", None) in srv.requests

        contacted, reply = await avalon._send_ascset_pipe(srv.host, avalon.encode_reboot(), port=srv.port)
        assert contacted
        outcome = avalon._outcome_from_reply("reboot", reply, contacted=contacted)
        assert outcome.status == avalon.OP_API_NOT_ALLOWED


@pytest.mark.asyncio
async def test_ascset_unreachable_on_closed_port():
    # Real-socket analogue of the monkeypatched "unreachable" case: bind, capture
    # the port, stop, then send to the now-closed port.
    srv = await MockCgminerServer(_writable_avalon()).start()
    host, port = srv.host, srv.port
    await srv.stop()

    contacted, reply = await avalon._send_ascset_pipe(
        host,
        avalon.encode_reboot(),
        port=port,
        timeout=1.0,
    )
    outcome = avalon._outcome_from_reply("reboot", reply, contacted=contacted)

    assert contacted is False
    assert outcome.status == avalon.OP_UNREACHABLE
    assert outcome.device_contact is False
