"""Offline tests for the stock Bitmain backend."""

import asyncio
import json
from pathlib import Path

from dcent_toolbox.backends.stock_antminer import (
    REMOTE_POOL_CONFIG_STAGING,
    StockAntminerBackend,
    _apply_stock_config_value,
    _apply_stock_pool_config,
    _parse_stock_config_value,
    _split_stock_config_output,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PoolConfig


def test_apply_stock_pool_config_preserves_unrelated_fields_and_limits_to_three():
    original = json.dumps({
        "api-listen": True,
        "bitmain-fan-ctrl": False,
        "pools": [{"url": "old", "user": "old.worker", "pass": "oldpass"}],
    })
    pools = [
        PoolConfig(url="stratum+tcp://a:3333", worker="w.a", password="x"),
        PoolConfig(url="stratum+tcp://b:3333", worker="w.b", password="y"),
        PoolConfig(url="stratum+tcp://c:3333", worker="w.c", password="z"),
        PoolConfig(url="stratum+tcp://ignored:3333", worker="w.d", password="n"),
    ]

    updated = _apply_stock_pool_config(original, pools)

    assert updated is not None
    data = json.loads(updated)
    assert data["api-listen"] is True
    assert data["bitmain-fan-ctrl"] is False
    assert data["pools"] == [
        {"url": "stratum+tcp://a:3333", "user": "w.a", "pass": "x"},
        {"url": "stratum+tcp://b:3333", "user": "w.b", "pass": "y"},
        {"url": "stratum+tcp://c:3333", "user": "w.c", "pass": "z"},
    ]


def test_split_stock_config_output_accepts_only_known_config_paths():
    body = '{"pools":[]}\n'

    assert _split_stock_config_output(f"DCENT_CONFIG_PATH=/config/bmminer.conf\n{body}") == (
        "/config/bmminer.conf",
        body,
    )
    assert _split_stock_config_output("DCENT_CONFIG_PATH=/tmp/evil\n{}") is None
    assert _split_stock_config_output("{}") is None


def test_parse_stock_config_value_handles_common_json_scalars():
    assert _parse_stock_config_value("true") is True
    assert _parse_stock_config_value("false") is False
    assert _parse_stock_config_value("null") is None
    assert _parse_stock_config_value("650") == 650
    assert _parse_stock_config_value("13.5") == 13.5
    assert _parse_stock_config_value('{"mode":"auto"}') == {"mode": "auto"}
    assert _parse_stock_config_value("plain-string") == "plain-string"


def test_apply_stock_config_value_supports_top_level_and_dotted_paths():
    original = json.dumps({
        "api-listen": True,
        "bitmain-fan-ctrl": False,
        "pools": [{"url": "old", "user": "old.worker", "pass": "oldpass"}],
    })

    updated = _apply_stock_config_value(original, "bitmain-fan-ctrl", "true")
    assert updated is not None
    data = json.loads(updated)
    assert data["bitmain-fan-ctrl"] is True
    assert data["pools"] == [{"url": "old", "user": "old.worker", "pass": "oldpass"}]

    nested = _apply_stock_config_value(original, "dcent.test.value", "42")
    assert nested is not None
    assert json.loads(nested)["dcent"]["test"]["value"] == 42


def test_apply_stock_config_value_refuses_pool_edits():
    original = json.dumps({"pools": []})

    assert _apply_stock_config_value(original, "pools", "[]") is None
    assert _apply_stock_config_value(original, "pools.0.url", "stratum") is None


def test_stock_set_pools_uploads_config_then_restarts(monkeypatch):
    calls = {"ssh": [], "uploads": []}
    uploaded_paths: list[Path] = []
    config = json.dumps({
        "api-listen": True,
        "pools": [{"url": "old", "user": "old.worker", "pass": "oldpass"}],
    })

    async def fake_ssh_command(ip, user, password, cmd, timeout=10.0):
        calls["ssh"].append((ip, user, password, cmd, timeout))
        if "DCENT_CONFIG_PATH" in cmd:
            return f"DCENT_CONFIG_PATH=/config/bmminer.conf\n{config}"
        if "DCENT_POOLS_UPDATED" in cmd:
            assert 'backup="${cfg}.dcent-bak-$(date +%s)"' in cmd
            assert 'cp "$cfg" "$backup"' in cmd
            assert "/etc/init.d/bmminer.sh restart" in cmd
            return "DCENT_POOLS_UPDATED\n"
        return None

    async def fake_ssh_upload(ip, user, password, local_path, remote_path, timeout=30.0):
        local_path = Path(local_path)
        calls["uploads"].append((ip, user, password, local_path, remote_path, timeout))
        uploaded_paths.append(local_path)
        data = json.loads(local_path.read_text(encoding="utf-8"))
        assert remote_path == REMOTE_POOL_CONFIG_STAGING
        assert data["pools"] == [
            {"url": "stratum+tcp://pool:3333", "user": "worker.1", "pass": "pw"},
        ]
        return True

    monkeypatch.setattr("dcent_toolbox.backends.stock_antminer.ssh_command", fake_ssh_command)
    monkeypatch.setattr("dcent_toolbox.backends.stock_antminer.ssh_upload", fake_ssh_upload)

    miner = Miner(
        ip="192.168.1.50",
        make=MinerMake.BITMAIN,
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[22],
        credentials=("root", "admin"),
    )

    success = asyncio.run(StockAntminerBackend().set_pools(
        miner,
        [PoolConfig(url="stratum+tcp://pool:3333", worker="worker.1", password="pw")],
    ))

    assert success is True
    assert len(calls["ssh"]) == 2
    assert len(calls["uploads"]) == 1
    assert uploaded_paths and not uploaded_paths[0].exists()


def test_stock_get_and_set_config_use_guarded_config_path(monkeypatch):
    calls = {"ssh": [], "uploads": []}
    uploaded_paths: list[Path] = []
    config = json.dumps({
        "api-listen": True,
        "bitmain-fan-ctrl": False,
        "nested": {"value": 7},
    })

    async def fake_ssh_command(ip, user, password, cmd, timeout=10.0):
        calls["ssh"].append((ip, user, password, cmd, timeout))
        if "DCENT_CONFIG_PATH" in cmd:
            return f"DCENT_CONFIG_PATH=/config/cgminer.conf\n{config}"
        if "DCENT_CONFIG_UPDATED" in cmd:
            assert "cfg=/config/cgminer.conf" in cmd
            return "DCENT_CONFIG_UPDATED\n"
        return None

    async def fake_ssh_upload(ip, user, password, local_path, remote_path, timeout=30.0):
        local_path = Path(local_path)
        calls["uploads"].append((ip, user, password, local_path, remote_path, timeout))
        uploaded_paths.append(local_path)
        data = json.loads(local_path.read_text(encoding="utf-8"))
        assert data["bitmain-fan-ctrl"] is True
        assert data["nested"]["value"] == 7
        assert remote_path == REMOTE_POOL_CONFIG_STAGING
        return True

    monkeypatch.setattr("dcent_toolbox.backends.stock_antminer.ssh_command", fake_ssh_command)
    monkeypatch.setattr("dcent_toolbox.backends.stock_antminer.ssh_upload", fake_ssh_upload)

    miner = Miner(
        ip="192.168.1.51",
        make=MinerMake.BITMAIN,
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[22],
        credentials=("root", "admin"),
    )
    backend = StockAntminerBackend()

    assert asyncio.run(backend.get_config(miner, "nested.value")) == "7"
    assert asyncio.run(backend.set_config(miner, "bitmain-fan-ctrl", "true")) is True
    assert len(calls["uploads"]) == 1
    assert uploaded_paths and not uploaded_paths[0].exists()
