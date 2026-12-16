# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SSH transport with 3-layer fallback: paramiko -> node.js -> sshpass."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import subprocess
from pathlib import Path

from dcent_toolbox.utils.logging import log

# Optional import
try:
    import paramiko
    HAS_PARAMIKO = True
except ImportError:
    HAS_PARAMIKO = False


class SSHHostKeyMismatchError(RuntimeError):
    """Terminal SSH trust failure; callers must not try weaker fallbacks."""


class SSHAuthenticationError(RuntimeError):
    """SSH negotiated successfully, but the supplied account was rejected."""


_NODE_HOST_KEY_REFUSAL_MARKERS = (
    "DCENT SSH HOST KEY CHANGED",
    "known-hosts file is unreadable/corrupt",
)


def node_stderr_indicates_host_key_refusal(stderr: str | bytes) -> bool:
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    return any(marker in stderr for marker in _NODE_HOST_KEY_REFUSAL_MARKERS)


def _toolbox_config_dir() -> Path:
    home = os.environ.get("DCENT_HOME", "").strip()
    if home:
        return Path(home) / ".dcent"
    return Path.home() / ".dcent"


def toolbox_known_hosts_path() -> Path:
    override = os.environ.get("DCENT_TOOLBOX_KNOWN_HOSTS", "").strip()
    if override:
        return Path(override)
    return _toolbox_config_dir() / "known_hosts"


def toolbox_node_known_hosts_path() -> Path:
    override = os.environ.get("DCENT_TOOLBOX_NODE_KNOWN_HOSTS", "").strip()
    if override:
        return Path(override)
    return _toolbox_config_dir() / "known_hosts.node.json"


def _host_key_sha256(key) -> str:
    digest = hashlib.sha256(key.asbytes()).digest()
    return base64.b64encode(digest).decode("ascii").rstrip("=")


if HAS_PARAMIKO:
    class _DcentTOFUPolicy(paramiko.MissingHostKeyPolicy):
        """Trust-on-first-use policy backed by the toolbox known_hosts file."""

        def __init__(self, known_hosts_path: Path):
            self.known_hosts_path = known_hosts_path

        def missing_host_key(self, client, hostname, key) -> None:
            self.known_hosts_path.parent.mkdir(parents=True, exist_ok=True)
            client.get_host_keys().add(hostname, key.get_name(), key)
            client.save_host_keys(str(self.known_hosts_path))
            log.warning(
                "SSH host key first contact pinned for %s in %s "
                "(%s SHA256:%s)",
                hostname,
                self.known_hosts_path,
                key.get_name(),
                _host_key_sha256(key),
            )


def configure_paramiko_known_hosts(client) -> Path:
    """Configure Paramiko with toolbox TOFU host-key persistence."""
    path = toolbox_known_hosts_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(exist_ok=True)
    client.load_host_keys(str(path))
    client.set_missing_host_key_policy(_DcentTOFUPolicy(path))
    return path


def warn_bad_host_key(ip: str, exc: Exception) -> None:
    expected = getattr(exc, "expected_key", None)
    got = getattr(exc, "key", None)
    expected_fp = _host_key_sha256(expected) if expected is not None else "unknown"
    got_fp = _host_key_sha256(got) if got is not None else "unknown"
    log.warning(
        "SSH HOST KEY CHANGED for %s. Refusing connection. "
        "Expected SHA256:%s, got SHA256:%s. If this miner was deliberately "
        "reimaged, remove the matching entry from %s after verifying the LAN "
        "target out of band.",
        ip,
        expected_fp,
        got_fp,
        toolbox_known_hosts_path(),
    )


def _native_ssh_known_hosts_args() -> list[str]:
    path = toolbox_known_hosts_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(exist_ok=True)
    path_for_ssh = path.as_posix() if os.name == "nt" else str(path)
    return [
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={path_for_ssh}",
    ]


def node_known_hosts_env() -> dict[str, str]:
    path = toolbox_node_known_hosts_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    return {"DCENT_SSH_KNOWN_HOSTS_JSON": str(path)}


async def ssh_command(
    ip: str,
    user: str,
    password: str,
    cmd: str,
    timeout: float = 10.0,
) -> str | None:
    """Execute SSH command on a miner. Tries paramiko, then node, then sshpass.

    Returns stdout on success, None on failure.
    """
    # Method 1: paramiko (handles legacy crypto for old miners)
    if HAS_PARAMIKO:
        try:
            result = await asyncio.to_thread(
                _paramiko_exec, ip, user, password, cmd, timeout
            )
        except SSHHostKeyMismatchError:
            return None
        if result is not None:
            return result

    # Method 2: node ssh_cmd.js (handles diffie-hellman-group1-sha1)
    try:
        result = await _node_ssh_exec(ip, user, password, cmd, timeout)
    except SSHHostKeyMismatchError:
        return None
    if result is not None:
        return result

    # Method 3: sshpass + native ssh
    result = await _sshpass_exec(ip, user, password, cmd, timeout)
    return result


async def ssh_upload(
    ip: str,
    user: str,
    password: str,
    local_path: str | Path,
    remote_path: str,
    timeout: float = 30.0,
) -> bool:
    """Upload a file to a miner via SFTP/SCP."""
    local_path = Path(local_path)

    # Method 1: paramiko SFTP
    if HAS_PARAMIKO:
        try:
            result = await asyncio.to_thread(
                _paramiko_upload, ip, user, password, str(local_path), remote_path, timeout
            )
        except SSHHostKeyMismatchError:
            return False
        if result:
            return True

    # Method 2: scp fallback
    if await _scp_upload(ip, user, password, str(local_path), remote_path, timeout):
        return True

    # Last resort - `base64 -d` over the exec channel.
    if HAS_PARAMIKO:
        try:
            return await asyncio.to_thread(
                _paramiko_upload_via_exec, ip, user, password, str(local_path), remote_path, timeout
            )
        except SSHHostKeyMismatchError:
            return False
    return False


async def ssh_download(
    ip: str,
    user: str,
    password: str,
    remote_path: str,
    local_path: str | Path,
    timeout: float = 120.0,
) -> bool:
    """Download a file from a miner via SFTP/SCP."""
    local_path = Path(local_path)

    if HAS_PARAMIKO:
        try:
            result = await asyncio.to_thread(
                _paramiko_download, ip, user, password, remote_path, str(local_path), timeout
            )
        except SSHHostKeyMismatchError:
            return False
        if result:
            return True

    if await _scp_download(ip, user, password, remote_path, str(local_path), timeout):
        return True

    # Last resort — `cat | base64` over exec channel.
    # Required for old dropbear (≤2019) without sftp-server (e.g. stock Bitmain BB).
    if HAS_PARAMIKO:
        try:
            return await asyncio.to_thread(
                _paramiko_download_via_exec, ip, user, password, remote_path, str(local_path), timeout
            )
        except SSHHostKeyMismatchError:
            return False
    return False


def _paramiko_exec(
    ip: str, user: str, password: str, cmd: str, timeout: float
) -> str | None:
    """Execute SSH command via paramiko."""
    client = paramiko.SSHClient()
    configure_paramiko_known_hosts(client)
    try:
        client.connect(
            ip, username=user, password=password,
            timeout=timeout, look_for_keys=False, allow_agent=False,
            disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]},
        )
        stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        output = stdout.read().decode("utf-8", errors="replace")
        return output
    except paramiko.BadHostKeyException as e:
        warn_bad_host_key(ip, e)
        raise SSHHostKeyMismatchError(str(e)) from e
    except Exception:
        return None
    finally:
        client.close()


def _paramiko_upload(
    ip: str, user: str, password: str,
    local_path: str, remote_path: str, timeout: float,
) -> bool:
    """Upload file via paramiko SFTP."""
    client = paramiko.SSHClient()
    configure_paramiko_known_hosts(client)
    try:
        client.connect(
            ip, username=user, password=password,
            timeout=timeout, look_for_keys=False, allow_agent=False,
            disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]},
        )
        sftp = client.open_sftp()
        sftp.put(local_path, remote_path)
        sftp.close()
        return True
    except paramiko.BadHostKeyException as e:
        warn_bad_host_key(ip, e)
        raise SSHHostKeyMismatchError(str(e)) from e
    except Exception as e:
        log.debug(f"SFTP upload failed: {e}")
        return False
    finally:
        client.close()


def _paramiko_download(
    ip: str, user: str, password: str,
    remote_path: str, local_path: str, timeout: float,
) -> bool:
    """Download file via paramiko SFTP."""
    client = paramiko.SSHClient()
    configure_paramiko_known_hosts(client)
    try:
        client.connect(
            ip, username=user, password=password,
            timeout=timeout, look_for_keys=False, allow_agent=False,
            disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]},
        )
        sftp = client.open_sftp()
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        sftp.get(remote_path, local_path)
        sftp.close()
        return True
    except paramiko.BadHostKeyException as e:
        warn_bad_host_key(ip, e)
        raise SSHHostKeyMismatchError(str(e)) from e
    except Exception as e:
        log.debug(f"SFTP download failed: {e}")
        return False
    finally:
        client.close()


def _paramiko_download_via_exec(
    ip: str, user: str, password: str,
    remote_path: str, local_path: str, timeout: float,
) -> bool:
    """Download a file via `cat | base64` over the exec channel.

    Fallback for SSH servers without sftp-server (old dropbear ≤ 2019, e.g.
    stock Bitmain BB-platform Antminer Dec 2022 firmware). Confirmed working
    on lab unit (Antminer S19j Pro stock) 2026-04-29.
    """
    client = paramiko.SSHClient()
    configure_paramiko_known_hosts(client)
    try:
        client.connect(
            ip, username=user, password=password,
            timeout=timeout, look_for_keys=False, allow_agent=False,
            disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]},
        )
        # base64 < FILE works on most busybox; some need cat | base64 instead.
        # Quote with single quotes to defang shell metachars in filename.
        safe = remote_path.replace("'", "'\\''")
        cmd = f"base64 < '{safe}' 2>/dev/null || cat '{safe}' 2>/dev/null | base64"
        stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        encoded = stdout.read()
        if not encoded:
            return False
        try:
            decoded = base64.b64decode(encoded)
        except Exception as e:
            log.debug(f"base64 decode failed: {e}")
            return False
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        Path(local_path).write_bytes(decoded)
        return True
    except paramiko.BadHostKeyException as e:
        warn_bad_host_key(ip, e)
        raise SSHHostKeyMismatchError(str(e)) from e
    except Exception as e:
        log.debug(f"exec-channel download failed: {e}")
        return False
    finally:
        client.close()


def _quote_remote_path(remote_path: str) -> str:
    """Quote a remote shell path for simple single-command SSH exec calls."""
    return "'" + remote_path.replace("'", "'\\''") + "'"


def _base64_upload_command(remote_path: str) -> str:
    return f"base64 -d > {_quote_remote_path(remote_path)}"


def _paramiko_upload_via_exec(
    ip: str,
    user: str,
    password: str,
    local_path: str,
    remote_path: str,
    timeout: float,
) -> bool:
    """Upload a file via `base64 -d` over the exec channel.

    Fallback for SSH servers without sftp-server or usable scp support.
    """
    client = paramiko.SSHClient()
    configure_paramiko_known_hosts(client)
    try:
        payload = base64.b64encode(Path(local_path).read_bytes()).decode("ascii")
        client.connect(
            ip, username=user, password=password,
            timeout=timeout, look_for_keys=False, allow_agent=False,
            disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]},
        )
        stdin, stdout, stderr = client.exec_command(
            _base64_upload_command(remote_path),
            timeout=timeout,
        )
        stdin.write(payload)
        stdin.channel.shutdown_write()
        return stdout.channel.recv_exit_status() == 0
    except paramiko.BadHostKeyException as e:
        warn_bad_host_key(ip, e)
        raise SSHHostKeyMismatchError(str(e)) from e
    except Exception as e:
        log.debug(f"exec-channel upload failed: {e}")
        return False
    finally:
        client.close()


def find_node_tool(name: str) -> Path | None:
    """Locate a Node SSH helper (``ssh_cmd.js`` / ``sftp_put.js``).

    These helpers are now vendored inside the package (``dcent_toolbox/_tools/``),
    so they ship with published packages and source checkouts too. The Node path is
    the SECONDARY SSH transport — paramiko is the core primary — used only for the
    most-ancient dropbear that paramiko cannot auth, and only when ``node`` is on
    PATH. Resolution honors the ``DCENT_TOOLS_DIR`` override, then the vendored
    copy, then a repo-root ``tools/`` dir (development monorepo). Returns None if
    not found (graceful — callers fall back to paramiko).
    """
    from dcent_toolbox._tools import resolve

    return resolve(name)


def ssh_transport_available() -> tuple[bool, str]:
    """Report whether at least one SSH transport layer is usable, with detail.

    The 3-layer fallback is paramiko -> node ssh_cmd.js -> sshpass. On a clean
    Windows host with only a bare `pip install`, paramiko is the ONLY viable
    layer (the node helpers aren't packaged in the wheel and sshpass does not
    exist on Windows) — which is why paramiko is now a CORE dependency. This
    helper lets `dcent doctor`/install preflights surface an actionable error
    instead of silently returning None when no transport exists (A2c-1).

    Returns (available, detail) where detail names the present/absent layers.
    """
    import shutil

    layers: list[str] = []
    if HAS_PARAMIKO:
        layers.append("paramiko")
    if find_node_tool("ssh_cmd.js") is not None and shutil.which("node") is not None:
        layers.append("node")
    if shutil.which("sshpass") is not None:
        layers.append("sshpass")

    if layers:
        return True, "SSH transport available via: " + ", ".join(layers)
    return (
        False,
        "No SSH transport available. Install paramiko (`pip install paramiko>=3.0` "
        "or reinstall dcent-toolbox — paramiko is a core dependency), or provide "
        "node + the repo tools/ssh_cmd.js helper, or sshpass (POSIX).",
    )


async def _terminate(proc) -> None:
    """Best-effort kill+reap of a subprocess after a timeout so it cannot
    orphan — an orphaned node/ssh/scp child keeps running (and, on the node
    path, would keep holding the password in its argv) after we stop awaiting."""
    if proc is None:
        return
    try:
        proc.kill()
        await proc.wait()
    except ProcessLookupError:
        pass


async def _node_ssh_exec(
    ip: str, user: str, password: str, cmd: str, timeout: float,
) -> str | None:
    """Execute SSH command via node ssh_cmd.js (legacy crypto support)."""
    node_ssh = find_node_tool("ssh_cmd.js")
    if not node_ssh:
        return None

    import os

    # Pass the password via env, NOT argv: argv is world-visible (ps / /proc /
    # Task Manager). ssh_cmd.js reads DCENT_SSH_PASSWORD and falls back to argv
    # for standalone callers (so deploy scripts still work).
    # MSYS_NO_PATHCONV / MSYS2_ARG_CONV_EXCL stop Git-bash/MSYS2 from mangling
    # remote POSIX paths in argv (e.g. /tmp/dcent_gather.sh, NAND device paths)
    # into Windows paths. The node UPLOAD path sets these via
    # ssh_session._node_subprocess_env(); the exec path must match (A2c-3).
    env = {
        **os.environ,
        "MSYS_NO_PATHCONV": os.environ.get("MSYS_NO_PATHCONV", "1"),
        "MSYS2_ARG_CONV_EXCL": os.environ.get("MSYS2_ARG_CONV_EXCL", "*"),
        "DCENT_SSH_PASSWORD": password,
        **node_known_hosts_env(),
    }
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "node", str(node_ssh), ip, user, cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout + 5)
        if proc.returncode == 0:
            return stdout.decode("utf-8", errors="replace")
        if node_stderr_indicates_host_key_refusal(stderr):
            raise SSHHostKeyMismatchError(
                stderr.decode("utf-8", errors="replace").strip()
            )
    except asyncio.TimeoutError:
        await _terminate(proc)  # proc bound (timeout is from wait_for)
    except FileNotFoundError:
        pass  # node binary missing; proc may be unbound
    return None


async def _sshpass_exec(
    ip: str, user: str, password: str, cmd: str, timeout: float,
) -> str | None:
    """Execute SSH command via sshpass + native ssh.

    Uses SSHPASS env var to avoid password in process args (visible via ps).
    """
    ssh_args = [
        *_native_ssh_known_hosts_args(),
        "-o", "ConnectTimeout=5",
    ]

    proc = None
    try:
        if password:
            # Use -e flag (read password from SSHPASS env var) to avoid ps exposure
            args = ["sshpass", "-e", "ssh"] + ssh_args + [f"{user}@{ip}", cmd]
            env_override = {"SSHPASS": password}
        else:
            args = ["ssh"] + ssh_args + [f"{user}@{ip}", cmd]
            env_override = None

        import os
        env = {**os.environ, **env_override} if env_override else None

        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout + 5)
        if proc.returncode == 0:
            return stdout.decode("utf-8", errors="replace")
    except asyncio.TimeoutError:
        await _terminate(proc)
    except FileNotFoundError:
        pass  # sshpass/ssh binary missing
    return None


async def _scp_upload(
    ip: str, user: str, password: str,
    local_path: str, remote_path: str, timeout: float,
) -> bool:
    """Upload file via sshpass + scp.

    Uses SSHPASS env var and subprocess_exec to prevent shell injection.
    """
    ssh_args = [
        *_native_ssh_known_hosts_args(),
        "-o", "ConnectTimeout=5",
    ]

    proc = None
    try:
        import os
        args = [
            "sshpass", "-e", "scp", "-O",
        ] + ssh_args + [local_path, f"{user}@{ip}:{remote_path}"]
        env = {**os.environ, "SSHPASS": password}

        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return proc.returncode == 0
    except asyncio.TimeoutError:
        await _terminate(proc)
        return False
    except FileNotFoundError:
        return False  # sshpass/scp binary missing


async def _scp_download(
    ip: str, user: str, password: str,
    remote_path: str, local_path: str, timeout: float,
) -> bool:
    """Download file via sshpass + scp."""
    ssh_args = [
        *_native_ssh_known_hosts_args(),
        "-o", "ConnectTimeout=5",
    ]

    proc = None
    try:
        import os
        Path(local_path).parent.mkdir(parents=True, exist_ok=True)
        args = [
            "sshpass", "-e", "scp", "-O",
        ] + ssh_args + [f"{user}@{ip}:{remote_path}", local_path]
        env = {**os.environ, "SSHPASS": password}

        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return proc.returncode == 0
    except asyncio.TimeoutError:
        await _terminate(proc)
        return False
    except FileNotFoundError:
        return False  # sshpass/scp binary missing
