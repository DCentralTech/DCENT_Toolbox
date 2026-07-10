"""Offline regression tests for SSH host-key TOFU persistence."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from dcent_toolbox.transport import ssh


class _FakeKey:
    def __init__(self, data: bytes, name: str = "ssh-ed25519"):
        self._data = data
        self._name = name

    def asbytes(self) -> bytes:
        return self._data

    def get_name(self) -> str:
        return self._name


class _FakeHostKeys:
    def __init__(self):
        self.added: list[tuple[str, str, _FakeKey]] = []

    def add(self, hostname: str, key_name: str, key: _FakeKey) -> None:
        self.added.append((hostname, key_name, key))


class _FakeClient:
    def __init__(self):
        self.host_keys = _FakeHostKeys()
        self.saved_path = ""

    def get_host_keys(self) -> _FakeHostKeys:
        return self.host_keys

    def save_host_keys(self, path: str) -> None:
        self.saved_path = path
        Path(path).write_text("# saved\n", encoding="utf-8")


def test_paramiko_tofu_policy_pins_first_contact(tmp_path):
    known_hosts = tmp_path / "known_hosts"
    client = _FakeClient()
    key = _FakeKey(b"first-key")

    policy = ssh._DcentTOFUPolicy(known_hosts)
    policy.missing_host_key(client, "192.0.2.10", key)

    assert client.host_keys.added == [("192.0.2.10", "ssh-ed25519", key)]
    assert client.saved_path == str(known_hosts)
    assert known_hosts.read_text(encoding="utf-8") == "# saved\n"


def test_bad_host_key_warning_is_loud_and_actionable(monkeypatch, caplog, tmp_path):
    known_hosts = tmp_path / "known_hosts"
    monkeypatch.setenv("DCENT_TOOLBOX_KNOWN_HOSTS", str(known_hosts))

    class _BadHostKey:
        expected_key = _FakeKey(b"expected")
        key = _FakeKey(b"changed")

    ssh.warn_bad_host_key("192.0.2.10", _BadHostKey())

    text = caplog.text
    assert "SSH HOST KEY CHANGED" in text
    assert "Refusing connection" in text
    assert str(known_hosts) in text


def test_native_ssh_args_use_toolbox_known_hosts(monkeypatch, tmp_path):
    known_hosts = tmp_path / "known_hosts"
    monkeypatch.setenv("DCENT_TOOLBOX_KNOWN_HOSTS", str(known_hosts))

    args = ssh._native_ssh_known_hosts_args()

    assert "StrictHostKeyChecking=accept-new" in args
    assert f"UserKnownHostsFile={known_hosts.as_posix()}" in args
    assert known_hosts.exists()


def test_node_known_hosts_env_uses_toolbox_config(monkeypatch, tmp_path):
    home = tmp_path / "home"
    monkeypatch.setenv("DCENT_HOME", str(home))
    monkeypatch.delenv("DCENT_TOOLBOX_NODE_KNOWN_HOSTS", raising=False)

    env = ssh.node_known_hosts_env()

    expected = home / ".dcent" / "known_hosts.node.json"
    assert env == {"DCENT_SSH_KNOWN_HOSTS_JSON": str(expected)}
    assert expected.parent.exists()


def test_transport_sources_do_not_reintroduce_tofu_bypasses():
    root = Path(__file__).resolve().parents[1]
    sources = [
        root / "src" / "dcent_toolbox" / "transport" / "ssh.py",
        root / "src" / "dcent_toolbox" / "transport" / "ssh_session.py",
        root / "src" / "dcent_toolbox" / "cli" / "commands" / "ssh.py",
    ]
    combined = "\n".join(p.read_text(encoding="utf-8") for p in sources)

    assert "AutoAddPolicy()" not in combined
    assert "StrictHostKeyChecking=no" not in combined


def test_node_helpers_have_host_verifier():
    from dcent_toolbox._tools import resolve

    for helper in ("ssh_cmd.js", "sftp_put.js"):
        p = resolve(helper)
        assert p is not None, f"{helper} not found"
        src = p.read_text(encoding="utf-8")
        assert "hostHash: 'sha256'" in src
        assert "hostVerifier: verifyHostKey" in src
        assert "DCENT SSH HOST KEY CHANGED" in src
        assert "known-hosts file is unreadable/corrupt" in src
        assert "if (known === null) return false" in src


def test_ssh_command_host_key_mismatch_stops_fallbacks(monkeypatch):
    calls: list[str] = []

    def _bad_paramiko(*args, **kwargs):
        calls.append("paramiko")
        raise ssh.SSHHostKeyMismatchError("changed host key")

    async def _node(*args, **kwargs):
        calls.append("node")
        raise AssertionError("Node fallback must not run after host-key mismatch")

    async def _native(*args, **kwargs):
        calls.append("native")
        raise AssertionError("native ssh fallback must not run after host-key mismatch")

    monkeypatch.setattr(ssh, "HAS_PARAMIKO", True)
    monkeypatch.setattr(ssh, "_paramiko_exec", _bad_paramiko)
    monkeypatch.setattr(ssh, "_node_ssh_exec", _node)
    monkeypatch.setattr(ssh, "_sshpass_exec", _native)

    result = asyncio.run(
        ssh.ssh_command("192.0.2.10", "root", "root", "true")
    )

    assert result is None
    assert calls == ["paramiko"]


def test_node_host_key_refusal_raises_terminal(monkeypatch, tmp_path):
    node_tool = tmp_path / "ssh_cmd.js"
    node_tool.write_text("// stub\n", encoding="utf-8")

    class _Proc:
        returncode = 1

        async def communicate(self):
            return b"", b"DCENT SSH HOST KEY CHANGED for 192.0.2.10:22"

        def kill(self):
            return None

        async def wait(self):
            return None

    async def _fake_exec(*args, **kwargs):
        return _Proc()

    monkeypatch.setattr(ssh, "find_node_tool", lambda name: node_tool)
    monkeypatch.setattr(ssh.asyncio, "create_subprocess_exec", _fake_exec)

    with pytest.raises(ssh.SSHHostKeyMismatchError):
        asyncio.run(
            ssh._node_ssh_exec("192.0.2.10", "root", "root", "true", 1.0)
        )


def test_ssh_command_node_host_key_mismatch_stops_native_fallback(monkeypatch):
    calls: list[str] = []

    async def _node(*args, **kwargs):
        calls.append("node")
        raise ssh.SSHHostKeyMismatchError("changed node host key")

    async def _native(*args, **kwargs):
        calls.append("native")
        raise AssertionError("native ssh fallback must not run after Node host-key mismatch")

    monkeypatch.setattr(ssh, "HAS_PARAMIKO", False)
    monkeypatch.setattr(ssh, "_node_ssh_exec", _node)
    monkeypatch.setattr(ssh, "_sshpass_exec", _native)

    result = asyncio.run(
        ssh.ssh_command("192.0.2.10", "root", "root", "true")
    )

    assert result is None
    assert calls == ["node"]
