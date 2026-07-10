"""Offline tests for SSH transport fallbacks."""

import asyncio

from dcent_toolbox.transport import ssh


def test_base64_upload_command_quotes_remote_paths():
    assert ssh._base64_upload_command("/tmp/dcent payload.bin") == (
        "base64 -d > '/tmp/dcent payload.bin'"
    )
    assert ssh._base64_upload_command("/tmp/dcent'payload.bin") == (
        "base64 -d > '/tmp/dcent'\\''payload.bin'"
    )


def test_ssh_upload_falls_back_to_exec_channel(monkeypatch, tmp_path):
    local_file = tmp_path / "payload.bin"
    local_file.write_bytes(b"payload")
    calls: list[str] = []

    def fake_paramiko_upload(*args):
        calls.append("sftp")
        return False

    async def fake_scp_upload(*args):
        calls.append("scp")
        return False

    def fake_exec_upload(ip, user, password, local_path, remote_path, timeout):
        calls.append("exec")
        assert ip == "192.0.2.10"
        assert user == "root"
        assert password == "admin"
        assert local_path == str(local_file)
        assert remote_path == "/tmp/payload.bin"
        return True

    monkeypatch.setattr(ssh, "HAS_PARAMIKO", True)
    monkeypatch.setattr(ssh, "_paramiko_upload", fake_paramiko_upload)
    monkeypatch.setattr(ssh, "_scp_upload", fake_scp_upload)
    monkeypatch.setattr(ssh, "_paramiko_upload_via_exec", fake_exec_upload)

    ok = asyncio.run(ssh.ssh_upload(
        "192.0.2.10",
        "root",
        "admin",
        local_file,
        "/tmp/payload.bin",
    ))

    assert ok is True
    assert calls == ["sftp", "scp", "exec"]
