"""Offline tests for the LuxOS backend."""

import asyncio
from pathlib import Path

from dcent_toolbox.backends.luxos import (
    LUXOS_GROUPS_CONFIG_PATH,
    REMOTE_LUXOS_GROUPS_STAGING,
    LuxOSBackend,
    _apply_luxos_pool_config,
    _read_luxos_pool_config,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PoolConfig


def _luxos_groups_config() -> str:
    return (
        "# Pool groups\n"
        "\n"
        "[[group]]\n"
        "name = \"default\"\n"
        "\n"
        "[[group.pool]]\n"
        "url = \"stratum+tcp://old:3333\"\n"
        "user = \"old.worker\"\n"
        "password = \"oldpass\"\n"
        "\n"
        "[[group.pool]]\n"
        "enabled = false\n"
        "url = \"stratum+tcp://disabled:3333\"\n"
        "user = \"disabled.worker\"\n"
    )


def test_read_luxos_pool_config_skips_disabled_entries():
    pools = _read_luxos_pool_config(_luxos_groups_config())

    assert len(pools) == 1
    assert pools[0].url == "stratum+tcp://old:3333"
    assert pools[0].worker == "old.worker"
    assert pools[0].password == "oldpass"


def test_apply_luxos_pool_config_preserves_group_and_comments():
    updated = _apply_luxos_pool_config(
        _luxos_groups_config(),
        [
            PoolConfig(url="stratum+tcp://a:3333", worker="w.a", password="x"),
            PoolConfig(url="stratum+tcp://b:3333", worker="w.b", password="y"),
        ],
    )

    assert updated is not None
    assert "# Pool groups" in updated
    assert 'name = "default"' in updated
    assert "old.worker" not in updated
    assert "disabled.worker" not in updated
    assert updated.count("[[group.pool]]") == 2
    assert 'url = "stratum+tcp://a:3333"' in updated
    assert 'user = "w.b"' in updated


def test_luxos_info_status_and_pools_use_http_api(monkeypatch):
    async def fake_http_post(url, data=None, json_data=None, files=None, username=None, password=None, timeout=30.0, digest_auth=False, headers=None):
        command = (json_data or {}).get("command")

        class Response:
            status_code = 200

            def json(self):
                if command == "version":
                    return {"VERSION": [{"Type": "Antminer S19K Pro", "LUXminer": "2026.4.3"}]}
                if command == "summary":
                    return {"SUMMARY": [{"GHS 5s": "12345.5", "Accepted": "7", "Rejected": "1", "Hardware Errors": "0", "Elapsed": "99"}]}
                if command == "fans":
                    return {"FAN": [{"RPM": "2200"}, {"RPM": "2300"}]}
                if command == "devs":
                    return {"DEVS": [{"ASC": 0, "MHS 5s": "1000000", "Temperature": "55.5", "Status": "Alive", "Board": "BHB56902"}]}
                if command == "pools":
                    return {"POOLS": [{"URL": "stratum+tcp://pool:3333", "User": "worker.1", "Pass": "pw"}]}
                return {}

        return Response()

    monkeypatch.setattr("dcent_toolbox.backends.luxos.http_post", fake_http_post)

    miner = Miner(ip="192.168.1.70", firmware=FirmwareType.LUXOS)
    backend = LuxOSBackend()

    miner = asyncio.run(backend.get_info(miner))
    status = asyncio.run(backend.get_status(miner))
    pools = asyncio.run(backend.get_pools(miner))

    assert miner.make == MinerMake.BITMAIN
    assert miner.model == "Antminer S19K Pro"
    assert miner.firmware_version == "2026.4.3"
    assert status.hashrate_ghs == 12345.5
    assert status.accepted == 7
    assert status.fan_speeds == [2200, 2300]
    assert miner.boards[0]["board"] == "BHB56902"
    assert pools[0].url == "stratum+tcp://pool:3333"
    assert pools[0].worker == "worker.1"


def test_luxos_pools_fall_back_to_groups_config(monkeypatch):
    async def fake_http_post(*args, **kwargs):
        return None

    async def fake_ssh_command(ip, user, password, cmd, timeout=10.0):
        assert LUXOS_GROUPS_CONFIG_PATH in cmd
        return f"DCENT_LUXOS_GROUPS_BEGIN\n{_luxos_groups_config()}"

    monkeypatch.setattr("dcent_toolbox.backends.luxos.http_post", fake_http_post)
    monkeypatch.setattr("dcent_toolbox.backends.luxos.ssh_command", fake_ssh_command)

    miner = Miner(
        ip="192.168.1.71",
        firmware=FirmwareType.LUXOS,
        ports_open=[22],
        credentials=("root", "root"),
    )

    pools = asyncio.run(LuxOSBackend().get_pools(miner))

    assert len(pools) == 1
    assert pools[0].worker == "old.worker"


def test_luxos_get_logs_uses_http_log_live(monkeypatch):
    async def fake_http_get_json(url, username=None, password=None, timeout=5.0, digest_auth=False, headers=None):
        assert url == "http://192.168.1.73:8080/log/live?page=0&page_size=100&sort=desc"
        assert username is None
        assert password is None
        return {
            "total_entries": 2,
            "entries": [
                {
                    "timestamp": "2026-04-29T12:00:00Z",
                    "level": "INFO",
                    "content": "luxminer started",
                },
                {"content": "pool connected"},
            ],
        }

    async def fake_ssh_command(*args, **kwargs):
        raise AssertionError("SSH fallback should not run when HTTP logs are available")

    monkeypatch.setattr("dcent_toolbox.backends.luxos.http_get_json", fake_http_get_json)
    monkeypatch.setattr("dcent_toolbox.backends.luxos.ssh_command", fake_ssh_command)

    miner = Miner(ip="192.168.1.73", firmware=FirmwareType.LUXOS)

    logs = asyncio.run(LuxOSBackend().get_logs(miner))

    assert "2026-04-29T12:00:00Z INFO luxminer started" in logs
    assert "pool connected" in logs


def test_luxos_set_pools_uploads_groups_config_and_restarts(monkeypatch):
    calls = {"ssh": [], "uploads": []}
    uploaded_paths: list[Path] = []

    async def fake_ssh_command(ip, user, password, cmd, timeout=10.0):
        calls["ssh"].append((ip, user, password, cmd, timeout))
        if "DCENT_LUXOS_GROUPS_BEGIN" in cmd:
            return f"DCENT_LUXOS_GROUPS_BEGIN\n{_luxos_groups_config()}"
        if "DCENT_LUXOS_GROUPS_UPDATED" in cmd:
            assert "cfg=/config/luxminer.conf.d/groups.toml" in cmd
            assert "/etc/init.d/luxminer-init restart" in cmd
            return "DCENT_LUXOS_GROUPS_UPDATED\n"
        return None

    async def fake_ssh_upload(ip, user, password, local_path, remote_path, timeout=30.0):
        local_path = Path(local_path)
        calls["uploads"].append((ip, user, password, local_path, remote_path, timeout))
        uploaded_paths.append(local_path)
        staged = local_path.read_text(encoding="utf-8")
        assert "old.worker" not in staged
        assert 'url = "stratum+tcp://pool:3333"' in staged
        assert 'user = "worker.1"' in staged
        assert remote_path == REMOTE_LUXOS_GROUPS_STAGING
        return True

    monkeypatch.setattr("dcent_toolbox.backends.luxos.ssh_command", fake_ssh_command)
    monkeypatch.setattr("dcent_toolbox.backends.luxos.ssh_upload", fake_ssh_upload)

    miner = Miner(
        ip="192.168.1.72",
        firmware=FirmwareType.LUXOS,
        ports_open=[22],
        credentials=("root", "root"),
    )

    success = asyncio.run(LuxOSBackend().set_pools(
        miner,
        [PoolConfig(url="stratum+tcp://pool:3333", worker="worker.1", password="pw")],
    ))

    assert success is True
    assert len(calls["ssh"]) == 2
    assert len(calls["uploads"]) == 1
    assert uploaded_paths and not uploaded_paths[0].exists()
