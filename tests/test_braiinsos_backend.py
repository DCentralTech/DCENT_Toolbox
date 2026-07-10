"""Offline tests for the BraiinsOS backend."""

import asyncio
from pathlib import Path

from dcent_toolbox.backends.braiinsos import (
    REMOTE_BOSMINER_CONFIG_STAGING,
    BraiinsOSBackend,
    _apply_braiins_pool_config,
    _apply_braiins_toml_value,
    _format_braiins_toml_value,
    _read_braiins_pool_config,
    _read_braiins_toml_value,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PoolConfig


def test_format_braiins_toml_value_handles_safe_scalars():
    assert _format_braiins_toml_value("true") == "true"
    assert _format_braiins_toml_value("650") == "650"
    assert _format_braiins_toml_value("13.5") == "13.5"
    assert _format_braiins_toml_value("0800") == '"0800"'
    assert _format_braiins_toml_value("fixed") == '"fixed"'
    assert _format_braiins_toml_value("[1, 2]") == "[1, 2]"
    assert _format_braiins_toml_value("bad\nvalue") is None


def test_apply_and_read_braiins_toml_value_preserves_shape():
    original = (
        "# bosminer config\n"
        "frequency = 500 # existing comment\n"
        "\n"
        "[fan]\n"
        "fan_mode = \"auto\"\n"
    )

    updated = _apply_braiins_toml_value(original, "frequency", "550")
    assert updated is not None
    assert "frequency = 550 # existing comment" in updated
    assert _read_braiins_toml_value(updated, "frequency") == "550"

    updated = _apply_braiins_toml_value(updated, "fan.fan_mode", "fixed")
    assert updated is not None
    assert 'fan_mode = "fixed"' in updated
    assert _read_braiins_toml_value(updated, "fan.fan_mode") == "fixed"

    updated = _apply_braiins_toml_value(updated, "autotuning.enabled", "true")
    assert updated is not None
    assert "[autotuning]" in updated
    assert "enabled = true" in updated


def test_apply_braiins_pool_config_replaces_pool_tables_only():
    original = (
        "[format]\n"
        "version = \"4.0\"\n"
        "\n"
        "[[group]]\n"
        "name = \"Default\"\n"
        "\n"
        "[[group.pool]]\n"
        "enabled = true\n"
        "url = \"old\"\n"
        "user = \"old.worker\"\n"
        "password = \"oldpass\"\n"
        "\n"
        "[autotuning]\n"
        "enabled = true\n"
    )

    updated = _apply_braiins_pool_config(
        original,
        [
            PoolConfig(url="stratum+tcp://a:3333", worker="w.a", password="x"),
            PoolConfig(url="stratum+tcp://b:3333", worker="w.b", password="y"),
        ],
    )

    assert updated is not None
    assert "version = \"4.0\"" in updated
    assert "old.worker" not in updated
    assert updated.count("[[group.pool]]") == 2
    assert 'url = "stratum+tcp://a:3333"' in updated
    assert 'user = "w.b"' in updated
    assert "[autotuning]\nenabled = true" in updated


def test_read_braiins_pool_config_skips_disabled_pools():
    config = (
        "[[group.pool]]\n"
        "enabled = true\n"
        "url = \"stratum+tcp://a:3333\"\n"
        "user = \"w.a\"\n"
        "password = \"x\"\n"
        "\n"
        "[[group.pool]]\n"
        "enabled = false\n"
        "url = \"stratum+tcp://disabled:3333\"\n"
        "user = \"w.disabled\"\n"
        "password = \"z\"\n"
    )

    pools = _read_braiins_pool_config(config)

    assert len(pools) == 1
    assert pools[0].url == "stratum+tcp://a:3333"
    assert pools[0].worker == "w.a"
    assert pools[0].password == "x"


def test_braiinsos_set_config_uploads_backup_and_restarts(monkeypatch):
    calls = {"ssh": [], "uploads": []}
    uploaded_paths: list[Path] = []
    config = "frequency = 500\n[fan]\nfan_mode = \"auto\"\n"

    async def fake_ssh_command(ip, user, password, cmd, timeout=10.0):
        calls["ssh"].append((ip, user, password, cmd, timeout))
        if "DCENT_BOSMINER_CONFIG_BEGIN" in cmd:
            return f"DCENT_BOSMINER_CONFIG_BEGIN\n{config}"
        if "DCENT_BOSMINER_CONFIG_UPDATED" in cmd:
            assert "cfg=/etc/bosminer.toml" in cmd
            assert 'backup="${cfg}.dcent-bak-$(date +%s)"' in cmd
            assert "killall -HUP bosminer" in cmd
            return "DCENT_BOSMINER_CONFIG_UPDATED\n"
        return None

    async def fake_ssh_upload(ip, user, password, local_path, remote_path, timeout=30.0):
        local_path = Path(local_path)
        calls["uploads"].append((ip, user, password, local_path, remote_path, timeout))
        uploaded_paths.append(local_path)
        staged = local_path.read_text(encoding="utf-8")
        assert "frequency = 575" in staged
        assert 'fan_mode = "auto"' in staged
        assert remote_path == REMOTE_BOSMINER_CONFIG_STAGING
        return True

    monkeypatch.setattr("dcent_toolbox.backends.braiinsos.ssh_command", fake_ssh_command)
    monkeypatch.setattr("dcent_toolbox.backends.braiinsos.ssh_upload", fake_ssh_upload)

    miner = Miner(
        ip="192.168.1.60",
        make=MinerMake.BITMAIN,
        firmware=FirmwareType.BRAIINSOS,
        ports_open=[22],
        credentials=("root", ""),
    )
    backend = BraiinsOSBackend()

    assert asyncio.run(backend.get_config(miner, "fan.fan_mode")) == "auto"
    assert asyncio.run(backend.set_config(miner, "frequency", "575")) is True
    assert len(calls["ssh"]) == 3
    assert len(calls["uploads"]) == 1
    assert uploaded_paths and not uploaded_paths[0].exists()


def test_braiinsos_get_pools_falls_back_to_bosminer_toml(monkeypatch):
    config = (
        "[[group.pool]]\n"
        "enabled = true\n"
        "url = \"stratum+tcp://pool:3333\"\n"
        "user = \"worker.1\"\n"
        "password = \"pw\"\n"
    )

    async def fake_api_get_pools(ip):
        return None

    async def fake_ssh_command(ip, user, password, cmd, timeout=10.0):
        assert "DCENT_BOSMINER_CONFIG_BEGIN" in cmd
        return f"DCENT_BOSMINER_CONFIG_BEGIN\n{config}"

    monkeypatch.setattr("dcent_toolbox.backends.braiinsos.api_get_pools", fake_api_get_pools)
    monkeypatch.setattr("dcent_toolbox.backends.braiinsos.ssh_command", fake_ssh_command)

    miner = Miner(
        ip="192.168.1.62",
        make=MinerMake.BITMAIN,
        firmware=FirmwareType.BRAIINSOS,
        ports_open=[22],
        credentials=("root", ""),
    )

    pools = asyncio.run(BraiinsOSBackend().get_pools(miner))

    assert len(pools) == 1
    assert pools[0].url == "stratum+tcp://pool:3333"
    assert pools[0].worker == "worker.1"
    assert pools[0].password == "pw"


def test_braiinsos_set_pools_uses_guarded_bosminer_config_path(monkeypatch):
    calls = {"ssh": [], "uploads": []}
    uploaded_paths: list[Path] = []
    config = (
        "[[group]]\n"
        "name = \"Default\"\n"
        "\n"
        "[[group.pool]]\n"
        "enabled = true\n"
        "url = \"old\"\n"
        "user = \"old.worker\"\n"
        "password = \"oldpass\"\n"
        "\n"
        "[autotuning]\n"
        "enabled = true\n"
    )

    async def fake_ssh_command(ip, user, password, cmd, timeout=10.0):
        calls["ssh"].append((ip, user, password, cmd, timeout))
        if "DCENT_BOSMINER_CONFIG_BEGIN" in cmd:
            return f"DCENT_BOSMINER_CONFIG_BEGIN\n{config}"
        if "DCENT_BOSMINER_CONFIG_UPDATED" in cmd:
            return "DCENT_BOSMINER_CONFIG_UPDATED\n"
        return None

    async def fake_ssh_upload(ip, user, password, local_path, remote_path, timeout=30.0):
        local_path = Path(local_path)
        calls["uploads"].append((ip, user, password, local_path, remote_path, timeout))
        uploaded_paths.append(local_path)
        staged = local_path.read_text(encoding="utf-8")
        assert "old.worker" not in staged
        assert 'url = "stratum+tcp://pool:3333"' in staged
        assert 'user = "worker.1"' in staged
        assert "[autotuning]\nenabled = true" in staged
        assert remote_path == REMOTE_BOSMINER_CONFIG_STAGING
        return True

    monkeypatch.setattr("dcent_toolbox.backends.braiinsos.ssh_command", fake_ssh_command)
    monkeypatch.setattr("dcent_toolbox.backends.braiinsos.ssh_upload", fake_ssh_upload)

    miner = Miner(
        ip="192.168.1.61",
        make=MinerMake.BITMAIN,
        firmware=FirmwareType.BRAIINSOS,
        ports_open=[22],
        credentials=("root", ""),
    )

    success = asyncio.run(BraiinsOSBackend().set_pools(
        miner,
        [PoolConfig(url="stratum+tcp://pool:3333", worker="worker.1", password="pw")],
    ))

    assert success is True
    assert len(calls["ssh"]) == 2
    assert len(calls["uploads"]) == 1
    assert uploaded_paths and not uploaded_paths[0].exists()
