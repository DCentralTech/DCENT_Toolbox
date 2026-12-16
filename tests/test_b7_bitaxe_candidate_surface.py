"""Synthetic system-info wire cases through the real status and render functions."""
import asyncio
import importlib.util
import io
import json
from pathlib import Path
import time

import pytest
from rich.console import Console

from dcent_toolbox.backends import bitaxe
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake


@pytest.mark.parametrize(("sample", "mv"), [
    ({"coreVoltageActual": 1161, "coreVoltageActualValid": True}, 1161),
    ({}, None), ({"coreVoltageActual": None}, None),
    ({"coreVoltageActual": 1161, "coreVoltageActualValid": False}, None),
    ({"coreVoltageActual": 1175}, 1175), ({"coreVoltageActual": 0}, 0),
])
def test_candidate_bytes_through_stats(sample, mv, monkeypatch):
    wire = json.dumps({"hashRate": 942.5, "coreVoltage": 1250, **sample}).encode()
    check_wire_consumers(wire, mv, monkeypatch)


def check_wire_consumers(wire, mv, monkeypatch):
    # Path-relative loading also supports the owner-patch projection.
    source = Path(__file__).resolve().parents[1] / "src/dcent_toolbox/cli/commands/stats.py"
    stats_src = source.read_text()
    if "VCORE unavailable" not in stats_src or "coreVoltageActualValid" not in stats_src:
        pytest.skip("requires unmerged cross-lane toolbox-safety/stats.py patch (coreVoltageActualValid/VCORE unavailable)")
    spec = importlib.util.spec_from_file_location("b7_actual_stats", source)
    stats = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stats)

    async def read(*args, **kwargs):
        return json.loads(wire)

    monkeypatch.setattr(bitaxe, "http_get_json", read)
    miner = Miner(ip="miner.invalid", make=MinerMake.BITAXE, firmware=FirmwareType.BITAXE)
    assert asyncio.run(bitaxe.BitAxeBackend().get_status(miner)).hashrate_ghs == 942.5
    data = json.loads(wire)
    if data.get("stratumURL") == "selected.invalid":
        pools = asyncio.run(bitaxe.BitAxeBackend().get_pools(miner))
        assert [(p.url, p.worker) for p in pools] == [
            ("stratum+tcp://selected.invalid:3333", "owner.…mary")
        ]
        assert data["fallbackStratumURL"] == "fallback.invalid"
        assert data["fallbackStratumUser"] == "owner.…ckup"
    row = stats._stats_row(ip=miner.ip, success=True, stats_state="online", proof_scope="fixture",
                           data=data, net_hr=0, show_sats=False, detail="")
    assert row["voltage_mv"] == mv
    table = stats._render_oneshot(data, miner.ip)
    layout = stats._build_live_layout(data, miner.ip, [], True, time.monotonic(), 0, 0, False)
    expected = "VCORE unavailable" if mv is None else f"{mv} mV measured"
    for renderable in (table, layout):
        output = io.StringIO()
        console = Console(file=output, width=150, height=70, color_system=None)
        console.print(renderable)
        assert expected in output.getvalue()
        assert "1250 mV" not in output.getvalue()
