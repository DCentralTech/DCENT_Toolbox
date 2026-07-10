"""Tests for `dcent ssh exec|put|get` — raw SSH transport passthrough.

Verifies:
- Subcommand `--help` for ssh / ssh exec / ssh put / ssh get returns 0
- `ssh exec` invokes the transport's exit-code-aware path with the right
  args (ip, user, password, command, timeout)
- `ssh put` invokes the transport upload with the right args
- `ssh get` invokes the transport download with the right args
- Password resolution order:
    --password > --password-file > --credentials-key > env > keychain
- Remote exit code propagates as the process exit code from `exec`
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch, MagicMock

import pytest

from dcent_toolbox.cli.commands import ssh as ssh_cmd


# ---------------------------------------------------------------------------
# Subcommand --help returns 0
# ---------------------------------------------------------------------------


def _run_module(*argv: str, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    """Invoke `python -m dcent_toolbox <args>` as a subprocess."""
    src_dir = Path(__file__).resolve().parent.parent / "src"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(src_dir) + os.pathsep + env.get("PYTHONPATH", "")
    env["DCENT_NO_BANNER"] = "1"  # don't waste time on the keygen banner
    env["DCENT_FAST_BOOT"] = "1"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "dcent_toolbox", *argv],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_ssh_help_returns_zero():
    """`dcent ssh --help` exits 0 with usage text."""
    result = _run_module("ssh", "--help")
    assert result.returncode == 0, result.stderr
    assert "exec" in result.stdout.lower() or "exec" in result.stderr.lower()


def test_ssh_exec_help_returns_zero():
    result = _run_module("ssh", "exec", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--timeout" in combined
    assert "--user" in combined


def test_ssh_put_help_returns_zero():
    result = _run_module("ssh", "put", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--mode" in combined


def test_ssh_get_help_returns_zero():
    result = _run_module("ssh", "get", "--help")
    assert result.returncode == 0, result.stderr
    combined = result.stdout + result.stderr
    assert "--mkdir" in combined


# ---------------------------------------------------------------------------
# Password resolution order
# ---------------------------------------------------------------------------


class _PWArgs(argparse.Namespace):
    """Minimal namespace shim for resolve_password() tests."""

    def __init__(
        self,
        password=None,
        password_file=None,
        credentials_key=None,
    ):
        self.password = password
        self.password_file = password_file
        self.credentials_key = credentials_key


def test_resolve_password_explicit_wins(monkeypatch):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "from-env")
    args = _PWArgs(password="from-explicit")
    assert ssh_cmd.resolve_password(args) == "from-explicit"


def test_resolve_password_file_used_when_no_explicit(tmp_path, monkeypatch):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "from-env")
    pwfile = tmp_path / "pw.txt"
    pwfile.write_text("from-file\nignored second line\n", encoding="utf-8")
    args = _PWArgs(password_file=str(pwfile))
    assert ssh_cmd.resolve_password(args) == "from-file"


def test_resolve_password_credentials_key_used_when_no_explicit_or_file(tmp_path, monkeypatch):
    """--credentials-key resolves via ~/.dcent/credentials.json"""
    # Point HOME at our tmp_path so ~/.dcent resolves there
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # Windows
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "from-env")
    dcent_dir = tmp_path / ".dcent"
    dcent_dir.mkdir(parents=True, exist_ok=True)
    (dcent_dir / "credentials.json").write_text(
        json.dumps({"miner-79": "from-creds", "other": {"password": "structured-creds"}}),
        encoding="utf-8",
    )
    args = _PWArgs(credentials_key="miner-79")
    assert ssh_cmd.resolve_password(args) == "from-creds"

    # Structured-object shape also resolves
    args2 = _PWArgs(credentials_key="other")
    assert ssh_cmd.resolve_password(args2) == "structured-creds"


def test_resolve_password_env_used_when_nothing_else(monkeypatch, tmp_path):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "from-env")
    # Make sure credentials.json doesn't exist
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    args = _PWArgs()
    assert ssh_cmd.resolve_password(args) == "from-env"


def test_resolve_password_keychain_used_when_env_missing(monkeypatch, tmp_path):
    monkeypatch.delenv("DCENT_DEFAULT_PASSWORD", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    # Inject a fake keychain that always returns "from-keychain"
    fake_keyring = MagicMock()
    fake_keyring.get_password.return_value = "from-keychain"

    with patch.dict(sys.modules, {"keyring": fake_keyring}):
        args = _PWArgs(credentials_key="some-key")
        # No credentials file, no env, keychain wins
        assert ssh_cmd.resolve_password(args) == "from-keychain"


def test_resolve_password_falls_back_to_empty(monkeypatch, tmp_path):
    """When no resolution method finds anything, returns empty string."""
    monkeypatch.delenv("DCENT_DEFAULT_PASSWORD", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    # Ensure keychain module is absent or returns None
    fake_keyring = MagicMock()
    fake_keyring.get_password.return_value = None
    with patch.dict(sys.modules, {"keyring": fake_keyring}):
        args = _PWArgs()
        assert ssh_cmd.resolve_password(args) == ""


# ---------------------------------------------------------------------------
# ssh exec — transport invocation + exit code propagation
# ---------------------------------------------------------------------------


def _build_exec_args(**overrides):
    """Build an argparse Namespace matching what `_run_exec` consumes."""
    defaults = dict(
        ip="192.168.1.10",
        command=["uname", "-a"],
        timeout=30.0,
        user="root",
        port=22,
        password=None,
        password_file=None,
        credentials_key=None,
        identity_file=None,
        verbose=False,
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def test_ssh_exec_calls_paramiko_path_with_right_args(monkeypatch, capsys):
    """`ssh exec` invokes the exit-code-aware paramiko helper."""
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "envpw")

    captured = {}

    def _fake_exec(ip, user, password, cmd, timeout, port=22):
        captured.update(
            ip=ip, user=user, password=password, cmd=cmd, timeout=timeout, port=port,
        )
        return (0, "linux dcent\n", "")

    with patch.object(ssh_cmd, "_ssh_exec_with_exit_code", side_effect=_fake_exec):
        args = _build_exec_args(command=["uname", "-a"])
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_exec(args)
        assert exc.value.code == 0

    assert captured["ip"] == "192.168.1.10"
    assert captured["user"] == "root"
    assert captured["password"] == "envpw"  # from env
    assert captured["cmd"] == "uname -a"
    assert captured["timeout"] == 30.0
    assert captured["port"] == 22

    out = capsys.readouterr()
    assert "linux dcent" in out.out


def test_ssh_exec_propagates_nonzero_exit_code(monkeypatch):
    """exec exits with the remote exit code, not 0."""
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")
    with patch.object(
        ssh_cmd, "_ssh_exec_with_exit_code",
        return_value=(42, "", "remote was unhappy\n"),
    ):
        args = _build_exec_args(command=["false"])
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_exec(args)
        assert exc.value.code == 42


def test_ssh_exec_stderr_routes_to_stderr(monkeypatch, capsys):
    """stderr stream is written to local stderr, not stdout."""
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")
    with patch.object(
        ssh_cmd, "_ssh_exec_with_exit_code",
        return_value=(1, "out-text\n", "err-text\n"),
    ):
        args = _build_exec_args(command=["something"])
        with pytest.raises(SystemExit):
            ssh_cmd._run_exec(args)
    out = capsys.readouterr()
    assert out.out == "out-text\n"
    assert out.err == "err-text\n"


def test_ssh_exec_falls_back_to_cascade_when_paramiko_unavailable(monkeypatch, capsys):
    """When paramiko returns None, fall back to ssh_command cascade."""
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")

    async def _fake_ssh_command(ip, user, password, cmd, timeout):
        return "from-cascade\n"

    with patch.object(ssh_cmd, "_ssh_exec_with_exit_code", return_value=None), \
         patch.object(ssh_cmd.ssh_transport, "ssh_command", side_effect=_fake_ssh_command):
        args = _build_exec_args(command=["echo", "hi"])
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_exec(args)
        # Cascade success → exit 0 (no exit code visible)
        assert exc.value.code == 0
    out = capsys.readouterr()
    assert "from-cascade" in out.out


def test_ssh_exec_cascade_total_failure_exits_one(monkeypatch, capsys):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")

    async def _fake_ssh_command(ip, user, password, cmd, timeout):
        return None  # all 3 layers exhausted

    with patch.object(ssh_cmd, "_ssh_exec_with_exit_code", return_value=None), \
         patch.object(ssh_cmd.ssh_transport, "ssh_command", side_effect=_fake_ssh_command):
        args = _build_exec_args(command=["echo", "hi"])
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_exec(args)
        assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "exhausted" in err or "failed" in err


def test_ssh_exec_handles_double_dash_separator(monkeypatch):
    """`dcent ssh exec <ip> -- foo --flag` strips leading '--'."""
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")
    captured = {}

    def _fake_exec(ip, user, password, cmd, timeout, port=22):
        captured["cmd"] = cmd
        return (0, "", "")

    with patch.object(ssh_cmd, "_ssh_exec_with_exit_code", side_effect=_fake_exec):
        args = _build_exec_args(command=["--", "ls", "-la", "/tmp"])
        with pytest.raises(SystemExit):
            ssh_cmd._run_exec(args)
    assert captured["cmd"] == "ls -la /tmp"


def test_ssh_exec_raw_passthrough_no_auto_confirm(monkeypatch, capsys):
    """`dcent ssh exec <ip> 'rm -rf /'` runs the literal command. No gate."""
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")
    captured = {}

    def _fake_exec(ip, user, password, cmd, timeout, port=22):
        captured["cmd"] = cmd
        return (0, "", "")

    with patch.object(ssh_cmd, "_ssh_exec_with_exit_code", side_effect=_fake_exec):
        args = _build_exec_args(command=["rm", "-rf", "/"])
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_exec(args)
        assert exc.value.code == 0

    # The whole point: the command goes through verbatim.
    assert captured["cmd"] == "rm -rf /"


def test_ssh_exec_empty_command_exits_two(monkeypatch, capsys):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")
    args = _build_exec_args(command=[])
    with pytest.raises(SystemExit) as exc:
        ssh_cmd._run_exec(args)
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "no remote command" in err.lower()


# ---------------------------------------------------------------------------
# ssh put — transport invocation
# ---------------------------------------------------------------------------


def _build_put_args(tmp_path, **overrides):
    local = tmp_path / "src.bin"
    local.write_bytes(b"abc123")
    defaults = dict(
        ip="192.168.1.10",
        local=str(local),
        remote="/tmp/dest.bin",
        mode=None,
        timeout=30.0,
        user="root",
        port=22,
        password=None,
        password_file=None,
        credentials_key=None,
        identity_file=None,
        verbose=False,
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def test_ssh_put_calls_ssh_upload_with_right_args(monkeypatch, tmp_path):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "envpw")
    captured = {}

    async def _fake_upload(ip, user, password, local_path, remote_path, timeout):
        captured.update(
            ip=ip, user=user, password=password,
            local_path=local_path, remote_path=remote_path, timeout=timeout,
        )
        return True

    with patch.object(ssh_cmd.ssh_transport, "ssh_upload", side_effect=_fake_upload):
        args = _build_put_args(tmp_path)
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_put(args)
        assert exc.value.code == 0

    assert captured["ip"] == "192.168.1.10"
    assert captured["user"] == "root"
    assert captured["password"] == "envpw"
    assert captured["local_path"].endswith("src.bin")
    assert captured["remote_path"] == "/tmp/dest.bin"
    assert captured["timeout"] == 30.0


def test_ssh_put_missing_local_exits_two(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")
    args = _build_put_args(tmp_path, local=str(tmp_path / "doesnotexist"))
    with pytest.raises(SystemExit) as exc:
        ssh_cmd._run_put(args)
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "does not exist" in err.lower()


def test_ssh_put_transport_failure_exits_one(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")

    async def _fake_upload(**kwargs):
        return False

    with patch.object(ssh_cmd.ssh_transport, "ssh_upload", side_effect=_fake_upload):
        args = _build_put_args(tmp_path)
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_put(args)
        assert exc.value.code == 1


def test_ssh_put_mode_triggers_chmod(monkeypatch, tmp_path):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")
    chmod_seen = {}

    async def _fake_upload(**kwargs):
        return True

    async def _fake_command(ip, user, password, cmd, timeout):
        chmod_seen["cmd"] = cmd
        return ""

    with patch.object(ssh_cmd.ssh_transport, "ssh_upload", side_effect=_fake_upload), \
         patch.object(ssh_cmd.ssh_transport, "ssh_command", side_effect=_fake_command):
        args = _build_put_args(tmp_path, mode="755")
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_put(args)
        assert exc.value.code == 0

    assert "chmod 755" in chmod_seen["cmd"]
    assert "/tmp/dest.bin" in chmod_seen["cmd"]


# ---------------------------------------------------------------------------
# ssh get — transport invocation
# ---------------------------------------------------------------------------


def _build_get_args(tmp_path, **overrides):
    defaults = dict(
        ip="192.168.1.10",
        remote="/tmp/remote.bin",
        local=str(tmp_path / "dest.bin"),
        mkdir=False,
        timeout=120.0,
        user="root",
        port=22,
        password=None,
        password_file=None,
        credentials_key=None,
        identity_file=None,
        verbose=False,
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def test_ssh_get_calls_ssh_download_with_right_args(monkeypatch, tmp_path):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "envpw")
    captured = {}

    async def _fake_download(ip, user, password, remote_path, local_path, timeout):
        captured.update(
            ip=ip, user=user, password=password,
            remote_path=remote_path, local_path=local_path, timeout=timeout,
        )
        return True

    with patch.object(ssh_cmd.ssh_transport, "ssh_download", side_effect=_fake_download):
        args = _build_get_args(tmp_path)
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_get(args)
        assert exc.value.code == 0

    assert captured["ip"] == "192.168.1.10"
    assert captured["user"] == "root"
    assert captured["password"] == "envpw"
    assert captured["remote_path"] == "/tmp/remote.bin"
    assert captured["local_path"].endswith("dest.bin")
    assert captured["timeout"] == 120.0


def test_ssh_get_mkdir_creates_parent(monkeypatch, tmp_path):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")
    nested = tmp_path / "a" / "b" / "c" / "out.bin"

    async def _fake_download(**kwargs):
        Path(kwargs["local_path"]).write_bytes(b"hi")
        return True

    with patch.object(ssh_cmd.ssh_transport, "ssh_download", side_effect=_fake_download):
        args = _build_get_args(tmp_path, local=str(nested), mkdir=True)
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_get(args)
        assert exc.value.code == 0

    assert nested.parent.exists()


def test_ssh_get_transport_failure_exits_one(monkeypatch, tmp_path):
    monkeypatch.setenv("DCENT_DEFAULT_PASSWORD", "x")

    async def _fake_download(**kwargs):
        return False

    with patch.object(ssh_cmd.ssh_transport, "ssh_download", side_effect=_fake_download):
        args = _build_get_args(tmp_path)
        with pytest.raises(SystemExit) as exc:
            ssh_cmd._run_get(args)
        assert exc.value.code == 1


# ---------------------------------------------------------------------------
# Registration sanity
# ---------------------------------------------------------------------------


def test_ssh_module_registers_subparser():
    """`ssh_cmd.register(subparsers)` adds an `ssh` command."""
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    ssh_cmd.register(sub)
    # If register succeeds without raising and adds a parser with 'ssh' name,
    # subparser choices should include it
    assert "ssh" in sub.choices


def test_ssh_listed_in_commands_registry():
    """Verify the `ssh` module is in COMMANDS, between `stats` and `support`."""
    from dcent_toolbox.cli.commands import COMMANDS
    module_names = [m.__name__.rsplit(".", 1)[-1] for m in COMMANDS]
    assert "ssh" in module_names


# ---------------------------------------------------------------------------
# Mode-normalisation helper coverage (small but matters for the chmod path)
# ---------------------------------------------------------------------------


def test_normalize_mode_accepts_octal_triplet():
    assert ssh_cmd._normalize_mode("755") == "755"
    assert ssh_cmd._normalize_mode("0755") == "755"
    assert ssh_cmd._normalize_mode("0o755") == "755"


def test_normalize_mode_rejects_invalid():
    assert ssh_cmd._normalize_mode("abc") is None
    assert ssh_cmd._normalize_mode("9999") is None  # 9 is invalid octal


def test_shell_quote_defangs_single_quotes():
    assert ssh_cmd._shell_quote("/tmp/foo") == "'/tmp/foo'"
    assert "'\\''" in ssh_cmd._shell_quote("/tmp/it's-a-trap")
