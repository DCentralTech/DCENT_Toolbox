import asyncio

from dcent_toolbox.core import installer
from dcent_toolbox.core import stock_installer


class _FakeSession:
    def __init__(self, output: str) -> None:
        self.output = output
        self.commands: list[str] = []
        self.closed = False

    async def exec_command(self, command: str, timeout: float = 10.0):
        self.commands.append(command)
        return 0, self.output

    def close(self) -> None:
        self.closed = True


def test_stock_verify_requires_dcentos_version_not_uname(monkeypatch):
    seen: dict[str, object] = {}
    fake_session = _FakeSession("DCENT_VERSION_BEGIN\n\nDCENT_VERSION_END\n5.10.0-stock\n")

    async def fake_try_ssh(ip, **kwargs):
        seen["credentials"] = kwargs["credentials"]
        seen["include_stock_s9_default"] = kwargs["include_stock_s9_default"]
        return fake_session

    async def fake_rediscover(*args, **kwargs):
        seen["rediscover_called"] = True
        return None

    monkeypatch.setattr(installer, "_try_ssh_connect", fake_try_ssh)
    monkeypatch.setattr(installer, "_rediscover_dcentos_by_mac", fake_rediscover)

    ok, proof, discovered_ip = asyncio.run(
        stock_installer._verify_stock_dcentos_boot(
            "192.168.1.50",
            "admin",
            "aa:bb:cc:dd:ee:ff",
            attempts=1,
            poll_interval_s=0.0,
        )
    )

    assert ok is False
    assert proof == ""
    assert discovered_ip == ""
    assert ("root", "admin") not in seen["credentials"]
    assert seen["include_stock_s9_default"] is False
    assert "DCENT_VERSION_BEGIN" in fake_session.commands[0]
    assert fake_session.closed is True
    assert seen["rediscover_called"] is True


def test_stock_verify_accepts_nonempty_dcentos_version(monkeypatch):
    fake_session = _FakeSession(
        "DCENT_VERSION_BEGIN\nDCENT_OS beta20260615\nDCENT_VERSION_END\n5.10.0-dcent\n"
    )

    async def fake_try_ssh(ip, **kwargs):
        return fake_session

    async def fake_rediscover(*args, **kwargs):  # pragma: no cover
        raise AssertionError("same-IP positive proof must not rediscover")

    monkeypatch.setattr(installer, "_try_ssh_connect", fake_try_ssh)
    monkeypatch.setattr(installer, "_rediscover_dcentos_by_mac", fake_rediscover)

    ok, proof, discovered_ip = asyncio.run(
        stock_installer._verify_stock_dcentos_boot(
            "192.168.1.50",
            "admin",
            "aa:bb:cc:dd:ee:ff",
            attempts=1,
            poll_interval_s=0.0,
        )
    )

    assert ok is True
    assert "DCENT_OS beta20260615" in proof
    assert "kernel 5.10.0-dcent" in proof
    assert discovered_ip == "192.168.1.50"


def test_stock_verify_mac_rediscovery_uses_dcentos_only_credentials(monkeypatch):
    seen: dict[str, object] = {}

    async def fake_try_ssh(ip, **kwargs):
        seen["try_credentials"] = kwargs["credentials"]
        seen["try_include_stock_s9_default"] = kwargs["include_stock_s9_default"]
        return None

    async def fake_rediscover(plan, original_ip, verify_creds, expected_slot, progress=None):
        seen["mac"] = plan.identity.mac
        seen["original_ip"] = original_ip
        seen["rediscover_credentials"] = verify_creds
        seen["expected_slot"] = expected_slot
        return "192.168.1.77", "DCENT_OS beta20260615 [re-found at new IP]"

    monkeypatch.setattr(installer, "_try_ssh_connect", fake_try_ssh)
    monkeypatch.setattr(installer, "_rediscover_dcentos_by_mac", fake_rediscover)

    ok, proof, discovered_ip = asyncio.run(
        stock_installer._verify_stock_dcentos_boot(
            "192.168.1.50",
            "admin",
            "aa:bb:cc:dd:ee:ff",
            attempts=1,
            poll_interval_s=0.0,
        )
    )

    assert ok is True
    assert proof.startswith("DCENT_OS beta20260615")
    assert discovered_ip == "192.168.1.77"
    assert seen["mac"] == "aa:bb:cc:dd:ee:ff"
    assert seen["original_ip"] == "192.168.1.50"
    assert seen["expected_slot"] is None
    assert seen["try_include_stock_s9_default"] is False
    assert ("root", "admin") not in seen["try_credentials"]
    assert ("root", "admin") not in seen["rediscover_credentials"]
