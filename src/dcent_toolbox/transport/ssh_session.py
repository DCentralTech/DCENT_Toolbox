# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Persistent SSH session with streaming stdout.

Unlike transport/ssh.py (which creates a new TCP connection per call),
SSHSession holds a single paramiko connection for the entire install operation.
This is critical for install workflows that do multiple uploads + commands.

Does NOT modify existing ssh.py — backward compatible.
"""

from __future__ import annotations

import asyncio
import codecs
import io
import math
import threading
import time as _time
from typing import Callable

from dcent_toolbox.transport.ssh import (
    SSHAuthenticationError,
    SSHHostKeyMismatchError,
    _quote_remote_path,
    configure_paramiko_known_hosts,
    node_known_hosts_env,
    node_stderr_indicates_host_key_refusal,
    warn_bad_host_key,
)
from dcent_toolbox.utils.logging import log

try:
    import paramiko
    HAS_PARAMIKO = True
except ImportError:
    HAS_PARAMIKO = False


class _SSHChannelExecutionError(Exception):
    """Separate worker failures from exceptions raised by progress callbacks."""


class _SSHProgressCallbackError(Exception):
    def __init__(self, error: Exception):
        super().__init__(str(error))
        self.error = error


class _SSHUploadConnectionChangedError(RuntimeError):
    """An upload must not continue or verify on a replacement connection."""


class SSHSession:
    """Persistent SSH session with SFTP upload and streaming exec.

    Usage:
        async with SSHSession(ip, user, password) as session:
            await session.upload_bytes(data, "/tmp/rootfs.squashfs")
            exit_code, output = await session.exec_streaming(
                "/tmp/stage1.sh", on_line=handle_progress
            )
    """

    def __init__(
        self,
        ip: str,
        user: str = "root",
        password: str = "",
        port: int = 22,
        timeout: float = 15.0,
    ):
        self.ip = ip
        self.user = user
        self.password = password
        self.port = port
        self.timeout = timeout
        self._client: paramiko.SSHClient | None = None

    async def __aenter__(self) -> SSHSession:
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        self.close()

    async def connect(self) -> None:
        """Establish SSH connection with keepalive.

        Tries modern paramiko first, then retries with legacy algorithms
        enabled for old miners (VNish dropbear uses diffie-hellman-group1-sha1,
        aes128-cbc, etc.).
        """
        if not HAS_PARAMIKO:
            raise RuntimeError("paramiko is required for SSHSession (pip install paramiko)")

        def _connect():
            # Modern paramiko connect (disables rsa-sha2-* for old dropbear)
            client = paramiko.SSHClient()
            configure_paramiko_known_hosts(client)
            try:
                client.connect(
                    self.ip,
                    port=self.port,
                    username=self.user,
                    password=self.password,
                    timeout=self.timeout,
                    look_for_keys=False,
                    allow_agent=False,
                    disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]},
                )
            except paramiko.BadHostKeyException as e:
                warn_bad_host_key(self.ip, e)
                client.close()
                raise SSHHostKeyMismatchError(str(e)) from e
            except paramiko.BadAuthenticationType:
                # Unsupported password auth is not a rejected password.
                # Preserve this type for the bounded transport-failure path;
                # another username may still offer password authentication.
                client.close()
                raise
            except paramiko.AuthenticationException:
                client.close()
                # Authentication proves the transport negotiated. A second
                # connection with weaker algorithms cannot fix a password.
                raise SSHAuthenticationError("SSH account authentication rejected") from None
            except paramiko.ssh_exception.SSHException:
                # Retry with legacy kex/cipher algorithms for VNish miners.
                # Paramiko 3.x disables some legacy algorithms by default;
                # re-enable them by passing an empty disabled list.
                client.close()
                client = paramiko.SSHClient()
                configure_paramiko_known_hosts(client)
                try:
                    client.connect(
                        self.ip,
                        port=self.port,
                        username=self.user,
                        password=self.password,
                        timeout=self.timeout,
                        look_for_keys=False,
                        allow_agent=False,
                        disabled_algorithms={
                            "pubkeys": ["rsa-sha2-256", "rsa-sha2-512"],
                            # Empty lists = don't disable any legacy algorithms
                            "kex": [],
                            "ciphers": [],
                            "keys": [],
                        },
                    )
                except paramiko.BadHostKeyException as e:
                    warn_bad_host_key(self.ip, e)
                    client.close()
                    raise SSHHostKeyMismatchError(str(e)) from e
                except paramiko.BadAuthenticationType:
                    client.close()
                    raise
                except paramiko.AuthenticationException:
                    client.close()
                    raise SSHAuthenticationError("SSH account authentication rejected") from None
                except Exception:
                    client.close()
                    raise
            except Exception:
                client.close()
                raise
            # Enable keepalive (every 15s) to detect dead connections
            transport = client.get_transport()
            if transport:
                transport.set_keepalive(15)
            return client

        self._client = await asyncio.to_thread(_connect)
        log.debug(f"SSH session established to {self.ip}")

    def close(self) -> None:
        """Close the SSH connection."""
        if self._client:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    @property
    def is_connected(self) -> bool:
        if self._client is None:
            return False
        transport = self._client.get_transport()
        return transport is not None and transport.is_active()

    async def _execute_channel(
        self, cmd: str, timeout: float, on_line: Callable[[str], None] | None = None,
    ) -> tuple[int, str]:
        """Drain both SSH streams under one deadline and own channel cleanup.

        Stderr shares the SSH receive window with stdout. It must be drained
        even though the public probe interface deliberately returns stdout
        only. Closing this channel never establishes the remote command's
        outcome: a detached flash writer can continue after a disconnect.
        """
        if not self.is_connected:
            raise RuntimeError("SSH session not connected")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("SSH execution timeout must be finite and positive")
        client = self._client
        transport = client.get_transport()
        loop = asyncio.get_running_loop()
        deadline = _time.monotonic() + timeout
        stopped = threading.Event()
        queue: asyncio.Queue[str | None] = asyncio.Queue()

        def remaining():
            seconds = deadline - _time.monotonic()
            if stopped.is_set() or seconds <= 0:
                raise TimeoutError("SSH execution deadline reached")
            return seconds

        def stop_unresolved_worker():
            stopped.set()
            if not task.done():
                # Channel.close sends user messages and can itself block on
                # stalled key exchange. Retire this exact transport instead:
                # public Transport.close disables sending, closes the socket
                # and unlinks its channels, unblocking the owned worker. An
                # unresolved connection must never serve the next command.
                if self._client is client and client.get_transport() is transport:
                    self._client = None
                transport.close()

        def enqueue(line):
            if on_line is not None:
                try:
                    loop.call_soon_threadsafe(queue.put_nowait, line)
                except RuntimeError:
                    pass  # A cancelled caller may already have closed its loop.

        def execute():
            channel = None
            try:
                channel = transport.open_session(timeout=remaining())
                # Cancellation can occur while open_session is pending. The
                # newly acquired channel must still be closed by this worker.
                channel.settimeout(remaining())
                channel.exec_command(cmd)
                decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                output = []
                pending = ""

                def accept(data, final=False):
                    nonlocal pending
                    text = decoder.decode(data, final=final)
                    output.append(text)
                    if on_line is not None:
                        pending += text
                        while "\n" in pending:
                            line, pending = pending.split("\n", 1)
                            enqueue(line)

                while True:
                    seconds = remaining()
                    progressed = False
                    if channel.recv_ready():
                        accept(channel.recv(32768))
                        progressed = True
                    if channel.recv_stderr_ready():
                        channel.recv_stderr(32768)
                        progressed = True
                    # Exit status can precede final output. Require peer EOF
                    # or close as well as empty buffers; otherwise a late
                    # readback record could be silently discarded.
                    if (channel.exit_status_ready()
                            and (channel.eof_received or channel.closed)
                            and not channel.recv_ready()
                            and not channel.recv_stderr_ready()):
                        break
                    if not progressed:
                        stopped.wait(min(.05, seconds))
                accept(b"", final=True)
                if pending:
                    enqueue(pending)
                return channel.recv_exit_status(), "".join(output)
            except TimeoutError:
                raise
            except Exception as error:
                raise _SSHChannelExecutionError(str(error)) from error
            finally:
                try:
                    if channel is not None:
                        channel.close()
                finally:
                    enqueue(None)

        task = loop.run_in_executor(None, execute)
        # On timeout/cancellation the worker can finish just after its awaiter.
        # Consume any exception without cancelling that still-owned worker.
        task.add_done_callback(lambda done: done.exception() if not done.cancelled() else None)
        try:
            if on_line is not None:
                while True:
                    line = await asyncio.wait_for(queue.get(), timeout=remaining())
                    if line is None:
                        break
                    try:
                        on_line(line)
                    except Exception as error:
                        raise _SSHProgressCallbackError(error) from error
            done, _ = await asyncio.wait((task,), timeout=remaining())
            if not done:
                raise TimeoutError("SSH execution deadline reached")
            return task.result()
        finally:
            stop_unresolved_worker()

    async def exec_command(self, cmd: str, timeout: float = 30.0) -> tuple[int, str]:
        """Execute a command and return its exit status and stdout only."""
        return await self._execute_channel(cmd, timeout)

    async def exec_streaming(
        self,
        cmd: str,
        on_line: Callable[[str], None] | None = None,
        timeout: float = 600.0,
    ) -> tuple[int, str]:
        """Execute with stdout lines delivered on the asyncio thread.

        ``timeout`` bounds the whole operation, including channel setup and
        every progress line. Transport failure or timeout returns status -1;
        callers must retain remote transaction custody when outcome is unknown.
        Cancellation and callback errors propagate after channel cleanup.
        """
        try:
            return await self._execute_channel(cmd, timeout, on_line)
        except _SSHProgressCallbackError as error:
            raise error.error from None
        except TimeoutError:
            log.warning(f"exec_streaming timed out after {timeout}s")
            return -1, "Execution timed out"
        except _SSHChannelExecutionError as error:
            log.warning(f"exec_streaming transport error: {error}")
            return -1, f"SSH exec error: {error}"

    async def _verify_remote_size(self, remote_path: str, expected: int) -> None:
        """Fail-closed remote byte-count gate.

        Defense in depth on top of sftp_put.js's own internal `wc -c`
        confirmation. A short / truncated / garbled payload on a path that
        may later be flashed to NAND is catastrophic, so a size mismatch
        (or an inability to read the remote size) RAISES — it is never
        downgraded to success.
        """
        rc, out = await self.exec_command(
            f"wc -c < {_quote_remote_path(remote_path)} 2>/dev/null || echo -1", timeout=30.0
        )
        remote = out.strip().split()[0] if out.strip() else "-1"
        if rc != 0 or remote != str(expected):
            raise RuntimeError(
                f"upload size mismatch on {self.ip}:{remote_path} "
                f"(remote={remote!r} expected={expected}) — refusing to "
                f"report a truncated upload as success"
            )

    async def _robust_upload_no_sftp(
        self, local_path: str, remote_path: str, expected_size: int,
        mode: int | None = None,
    ) -> None:
        """Upload a (potentially large) local file when SFTP is unavailable.

        Routes through the PROVEN `tools/sftp_put.js` chunked-backpressure
        transport instead of the old base64-over-exec storm. That old path
        base64-expanded the payload ~33% then drove it as ~480 sequential
        `echo -n '<48KB>' >> file.b64` exec channels for a 17 MB binary;
        legacy dropbear (e.g. DCENT_OS `dropbear_2025.88` on lab unit, which
        ships with NO sftp-server by design) forcibly closes the connection
        (WinError 10054) partway through that hammering, and the base64
        path had NO post-upload integrity check so a truncated decode could
        be reported as success. sftp_put.js does correct backpressure +
        EOF ordering + a remote `wc -c` confirm and exits NON-ZERO on a
        short write; we then re-verify the size from this session as well.
        """
        ok = await _node_sftp_put(
            self.ip, self.user, self.password, local_path, remote_path,
            max(self.timeout, 120.0),
        )
        if not ok:
            # sftp_put.js fails CLOSED (non-zero) on a short/truncated
            # upload — propagate that as a hard error, never as success.
            raise RuntimeError(
                f"Robust Node upload failed to {self.ip}:{remote_path} "
                f"(sftp_put.js non-zero — treated as a failed upload, "
                f"fail-closed)"
            )
        # Defense in depth: independently confirm the byte count from this
        # session before anyone treats the file as flashable.
        await self._verify_remote_size(remote_path, expected_size)
        if mode is not None:
            rc, _ = await self.exec_command(
                f"chmod {oct(mode)[2:]} {_quote_remote_path(remote_path)}", timeout=15.0
            )
            if rc != 0:
                raise RuntimeError(
                    f"chmod failed on {self.ip}:{remote_path} (rc={rc})"
                )

    async def _upload_sftp_owned(
        self,
        transfer: Callable[[paramiko.SFTPClient], None],
        remote_path: str,
        expected_size: int,
    ) -> None:
        """Own the captured SFTP worker and retire its transport on cancellation.

        Cancelling an asyncio await does not stop a running executor thread.
        Keep its future shielded and its client/transport fixed before queueing,
        so cancellation cannot leave it writing through a reusable connection
        or redirect a delayed worker onto a replacement client.
        """
        client = self._client
        if client is None:
            raise RuntimeError("SSH session not connected")
        transport = client.get_transport()
        if transport is None or not transport.is_active():
            raise RuntimeError("SSH session not connected")
        stopped = threading.Event()
        retirement_attempted = False

        def same_connection():
            return self._client is client and client.get_transport() is transport

        def require_connection():
            if not same_connection():
                raise _SSHUploadConnectionChangedError(
                    "SSH connection changed during upload; remote outcome unknown"
                )

        def retire():
            nonlocal retirement_attempted
            if retirement_attempted:
                return
            retirement_attempted = True
            stopped.set()
            if same_connection():
                self._client = None
            # SFTP/Channel.close can wait behind stalled key exchange. Public
            # Transport.close disables sending and unlinks the owned channels,
            # releasing the worker without touching a replacement connection.
            try:
                transport.close()
            except Exception as error:
                # Keep the original cancellation/custody error out of the
                # generic SFTP-to-Node fallback. Detachment refuses reuse;
                # a throwing close does not establish worker retirement.
                log.warning(
                    f"SSH upload retirement failed ({type(error).__name__}); "
                    "remote outcome unknown"
                )

        def _upload_sftp():
            sftp = None
            try:
                if stopped.is_set():
                    raise RuntimeError("SSH upload stopped before worker start")
                require_connection()
                sftp = transport.open_sftp_client()
                if stopped.is_set():
                    raise RuntimeError("SSH upload stopped during channel setup")
                transfer(sftp)
            finally:
                if sftp is not None:
                    sftp.close()

        loop = asyncio.get_running_loop()
        task = loop.run_in_executor(None, _upload_sftp)
        task.add_done_callback(lambda done: done.exception() if not done.cancelled() else None)

        async def retire_and_settle():
            retire()
            try:
                # Observe the owned worker without cancelling its future or
                # extending cleanup indefinitely. A repeated caller cancel
                # must still propagate the original custody/cancel error.
                await asyncio.wait((task,), timeout=.2)
            except asyncio.CancelledError:
                pass
            if not task.done():
                log.warning("SSH upload worker cleanup unresolved; remote outcome unknown")

        try:
            await asyncio.shield(task)
            # No await separates this identity check from the size probe's
            # normal channel capture. Check again when that probe returns.
            require_connection()
            await self._verify_remote_size(remote_path, expected_size)
            require_connection()
        except asyncio.CancelledError:
            await retire_and_settle()
            raise
        except _SSHUploadConnectionChangedError:
            await retire_and_settle()
            raise
        except Exception as error:
            if not same_connection():
                await retire_and_settle()
                raise _SSHUploadConnectionChangedError(
                    "SSH connection changed during upload; remote outcome unknown"
                ) from error
            raise
        finally:
            if not task.done():
                retire()

    async def upload_bytes(
        self,
        data: bytes,
        remote_path: str,
        mode: int = 0o644,
    ) -> None:
        """Upload bytes to a remote file, SFTP fast path then robust fallback.

        Tries SFTP first (sftp-capable dropbear/OpenSSH — unchanged fast
        path). For miners WITHOUT an sftp-server (DCENT_OS dropbear,
        BraiinsOS, legacy dropbear) it falls back to the proven
        `tools/sftp_put.js` chunked-backpressure transport with a
        fail-closed remote size verification — NOT the old base64-over-exec
        storm that legacy `dropbear_2025.88` forcibly closed at ~35% of a
        17 MB upload.

        Args:
            data: File content bytes.
            remote_path: Destination path on the miner.
            mode: File permissions (default 0o644).
        """
        if not self.is_connected:
            raise RuntimeError("SSH session not connected")

        # Own the SFTP fast path on its captured connection.
        try:
            def transfer(sftp):
                with sftp.file(remote_path, "wb") as f:
                    f.write(data)
                sftp.chmod(remote_path, mode)

            # Even on the SFTP path, never trust a flash-bound payload
            # without a size check (a short SFTP write must fail closed).
            await self._upload_sftp_owned(transfer, remote_path, len(data))
            log.debug(f"Uploaded {len(data)} bytes via SFTP to {self.ip}:{remote_path}")
            return
        except _SSHUploadConnectionChangedError:
            raise  # Never start an independent fallback after losing custody.
        except Exception as sftp_err:
            log.debug(
                f"SFTP unavailable/failed ({sftp_err}); using robust "
                f"sftp_put.js chunked-backpressure fallback"
            )

        # No-sftp fallback: stage the bytes to a temp file and push it via
        # the proven chunked-backpressure Node transport (fail-closed).
        import tempfile
        from pathlib import Path as _P

        tmp = None
        try:
            with tempfile.NamedTemporaryFile(delete=False) as fh:
                fh.write(data)
                tmp = fh.name
            await self._robust_upload_no_sftp(
                tmp, remote_path, len(data), mode=mode
            )
            log.debug(
                f"Uploaded {len(data)} bytes via robust Node fallback to "
                f"{self.ip}:{remote_path}"
            )
        finally:
            if tmp:
                try:
                    _P(tmp).unlink()
                except OSError:
                    pass

    async def upload_file(
        self,
        local_path: str,
        remote_path: str,
    ) -> None:
        """Upload a local file: SFTP fast path then robust fallback.

        SFTP-capable targets use the owned persistent fast path. Targets without
        an sftp-server fall back to the proven `tools/sftp_put.js`
        chunked-backpressure transport with a fail-closed remote size
        verification (the same robust mechanism `upload_bytes` uses).
        """
        if not self.is_connected:
            raise RuntimeError("SSH session not connected")

        from pathlib import Path as _P

        local_size = _P(local_path).stat().st_size

        # SFTP fast path with the same worker/cancellation custody as bytes.
        try:
            def transfer(sftp):
                sftp.put(local_path, remote_path)

            await self._upload_sftp_owned(transfer, remote_path, local_size)
            log.debug(f"Uploaded {local_path} to {self.ip}:{remote_path}")
            return
        except _SSHUploadConnectionChangedError:
            raise
        except Exception as sftp_err:
            log.debug(
                f"SFTP unavailable/failed ({sftp_err}); using robust "
                f"sftp_put.js chunked-backpressure fallback"
            )

        await self._robust_upload_no_sftp(local_path, remote_path, local_size)
        log.debug(
            f"Uploaded {local_path} via robust Node fallback to "
            f"{self.ip}:{remote_path}"
        )


# ---------------------------------------------------------------------------
# NodeSSHSession — additive fallback that mirrors SSHSession's 6-method
# interface over the Node ssh_cmd.js / sftp_put.js transport, for units
# paramiko cannot authenticate (ancient dropbear, e.g. the XIL lab unit
# `dropbear_2020.81`: "Error reading SSH protocol banner"). `_try_ssh_connect`
# falls back to it without touching SSHSession or the installer logic.
#
# SAFETY-CRITICAL CONTRACT: the install executor aborts the destructive NAND
# sequence on `exec_command` exit_code != 0, but the Node helpers return
# stdout-or-None and DO NOT surface the remote `$?`. So exec_*() reconstructs
# exit-code fidelity via a trailing sentinel and treats transport-failure
# (None / no sentinel) as a hard error — NEVER as rc=0. Unit-tested in
# tests/test_node_ssh_session.py.
# ---------------------------------------------------------------------------

_RC_MARKER = "__DCENT_NODE_RC__"


def _node_subprocess_env() -> dict:
    """Environment for the Node helper subprocess, hardened for Git-bash.

    On the Windows primary-dev host the toolbox is frequently invoked from a
    Git-bash / MSYS2 shell, whose path-mangling layer rewrites any argv
    token that looks like a POSIX absolute path (e.g. the *remote*
    `/tmp/dcentrald_runtime`) into a Windows path before `node` sees it —
    silently corrupting the destination on the miner. `create_subprocess_exec`
    does not go through a shell, but the MSYS runtime still mangles argv for
    child processes it spawns; set the documented opt-outs so remote POSIX
    paths are passed through verbatim. No-op on native Windows / Linux.
    """
    import os as _os

    env = dict(_os.environ)
    env.setdefault("MSYS_NO_PATHCONV", "1")
    env.setdefault("MSYS2_ARG_CONV_EXCL", "*")
    env.update(node_known_hosts_env())
    return env


_NODE_ABORT_GRACE_SECONDS = 5.0


async def _retire_node_upload(spawn_task, communicate_task, abort_nonce=None):
    """Join the one directly spawned Node and its retained pipe readers.

    This owns a single child, not a descendant process tree. The current
    sftp_put.js helper does not spawn local children. Keep this task alive
    through caller cancellation; killing without joining the existing
    communicate task can abandon readers or deadlock on full pipes.
    """
    try:
        proc = await spawn_task
    except BaseException:
        # No Process was handed to us. The original spawn exception still
        # propagates from the operation (or its cancellation is preserved).
        return
    if communicate_task is None:
        communicate_task = asyncio.create_task(proc.communicate())
    stop_requested = proc.returncode is None
    try:
        if proc.returncode is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass  # The same child exited between the check and signal.
            try:
                await asyncio.wait_for(
                    asyncio.shield(communicate_task),
                    timeout=_NODE_ABORT_GRACE_SECONDS,
                )
            except asyncio.TimeoutError:
                pass
    finally:
        try:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
        finally:
            try:
                stdout, _ = await communicate_task
            finally:
                await proc.wait()
    marker = ("DCENT_NODE_UPLOAD_ABORT_ACK_V1 " + abort_nonce).encode() if abort_nonce else None
    confirmed = (proc.returncode == 75 and marker is not None
                 and stdout.splitlines().count(marker) == 1)
    return {
        "local_child_reaped": proc.returncode is not None,
        "remote_exec_exit_acknowledged": confirmed,
        # An SSH exec acknowledgement does not independently inspect arbitrary
        # remote descendants or filesystem writers. Keep that distinction for
        # future installer consumers, even when all helper channels closed.
        "remote_quiescence": "not_independently_observed" if stop_requested or confirmed else "not_requested",
        "helper_exit_code": proc.returncode,
        "nonce_matched": confirmed,
    }


async def _join_node_retirement(retirement_task, operation_cancelled: bool) -> None:
    """Defer repeated cancellation until actual retirement has settled.

    Python 3.9-compatible: no Task.uncancel/TaskGroup. A cancellation that
    arrives during a successful operation's final join must still cancel
    the operation rather than allowing a late True result.
    """
    cancelled = operation_cancelled
    while not retirement_task.done():
        try:
            await asyncio.shield(retirement_task)
        except asyncio.CancelledError:
            cancelled = True
            if retirement_task.cancelled():
                break
        except BaseException:
            break  # Retrieve the original retirement failure below.
    if cancelled:
        try:
            retirement_task.result()
        except BaseException as error:
            raise asyncio.CancelledError() from error
        raise asyncio.CancelledError()
    retirement_task.result()


async def _node_sftp_put(
    ip: str, user: str, password: str, local_path: str, remote_path: str,
    timeout: float,
) -> bool:
    """Upload a file via tools/sftp_put.js (Node, legacy-crypto). True on success.

    `tools/sftp_put.js` is the PROVEN large-file transport for legacy
    dropbear with NO sftp-server: SFTP subsystem first, then a chunked
    `cat >` over an exec channel with CORRECT backpressure (real awaited
    'drain', stdin.end() only after the final write callback) and a remote
    `wc -c` size confirmation. It exits NON-ZERO on a short/truncated
    upload, so a truncated payload can NEVER be observed here as success
    (the load-bearing fail-closed contract documented in its header — this
    path also carries the eventual NAND-flash payload).
    """
    # Use the robust shared resolver (env override + bounded ancestor walk)
    # — the old parent×4/×5 guess missed the repo-root tools/ dir in the
    # src/... layout (same bug as _node_ssh_exec).
    from dcent_toolbox.transport.ssh import find_node_tool

    node_sftp = find_node_tool("sftp_put.js")
    if not node_sftp:
        return False
    # Pass the password via env, NOT argv (argv is world-visible in ps / /proc /
    # Task Manager). sftp_put.js reads DCENT_SSH_PASSWORD, falls back to argv.
    import secrets

    abort_nonce = secrets.token_hex(16)
    env = {**_node_subprocess_env(), "DCENT_SSH_PASSWORD": password,
           "DCENT_NODE_ABORT_NONCE": abort_nonce}
    # Keep ownership even if cancellation occurs after the OS creates the
    # child but before create_subprocess_exec hands its Process to this task.
    spawn_task = asyncio.create_task(asyncio.create_subprocess_exec(
        "node", str(node_sftp), ip, user, local_path, remote_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    ))
    communicate_task = None
    operation_cancelled = False
    try:
        proc = await asyncio.shield(spawn_task)
        communicate_task = asyncio.create_task(proc.communicate())
        _, stderr = await asyncio.wait_for(
            asyncio.shield(communicate_task), timeout=timeout + 10,
        )
        if proc.returncode != 0 and node_stderr_indicates_host_key_refusal(stderr):
            raise SSHHostKeyMismatchError(
                stderr.decode("utf-8", errors="replace").strip()
            )
        return proc.returncode == 0
    except asyncio.CancelledError:
        operation_cancelled = True
        raise
    except asyncio.TimeoutError:
        return False
    except FileNotFoundError:
        return False
    finally:
        retirement_task = asyncio.create_task(
            _retire_node_upload(spawn_task, communicate_task, abort_nonce)
        )
        await _join_node_retirement(retirement_task, operation_cancelled)


class NodeSSHSession:
    """Duck-typed SSHSession over the Node transport for legacy-dropbear units.

    Implements the exact 6-method surface the install pipeline uses
    (connect / is_connected / close / exec_command / exec_streaming /
    upload_bytes / upload_file). `dcent install`'s `_try_ssh_connect`
    returns `SSHSession | None`; callers only use the interface, so a
    NodeSSHSession instance is a drop-in fallback.

    Not a literal persistent socket (Node ssh_cmd.js is per-command) — but
    "persistent" was a paramiko performance detail, not a correctness
    requirement of the install flow, which is gated on per-command
    exit codes + output, both preserved here with fidelity.
    """

    def __init__(
        self,
        ip: str,
        user: str = "root",
        password: str = "",
        port: int = 22,
        timeout: float = 15.0,
    ):
        self.ip = ip
        self.user = user
        self.password = password
        self.port = port
        self.timeout = timeout
        self._connected = False

    async def __aenter__(self) -> NodeSSHSession:
        await self.connect()
        return self

    async def __aexit__(self, *exc) -> None:
        self.close()

    async def connect(self) -> None:
        """Verify the Node transport can run a command + recover its rc.

        Raises RuntimeError on failure so `_try_ssh_connect` treats this
        like a failed paramiko credential and moves on (no behavior change
        for paramiko-capable targets — this is only constructed after every
        paramiko attempt has already failed).
        """
        rc, out = await self._exec_with_rc("echo __DCENT_NODE_PROBE__", self.timeout)
        if rc != 0 or "__DCENT_NODE_PROBE__" not in out:
            raise RuntimeError(
                f"NodeSSHSession probe failed for {self.ip} (rc={rc})"
            )
        self._connected = True
        log.debug(f"Node SSH session established to {self.ip}")

    def close(self) -> None:
        self._connected = False

    @property
    def is_connected(self) -> bool:
        return self._connected

    async def _exec_with_rc(self, cmd: str, timeout: float) -> tuple[int, str]:
        """Run `cmd` over Node ssh_cmd.js, recovering the REAL remote $?.

        Appends a sentinel line so the remote exit code survives a transport
        that only returns stdout. Transport failure (None) or a missing
        sentinel is a HARD error (raise) — never silently rc=0, because the
        install executor's abort logic is gated on this exit code.
        """
        from dcent_toolbox.transport.ssh import _node_ssh_exec

        wrapped = f"{cmd}\n__rc=$?; echo; echo {_RC_MARKER}${{__rc}}"
        raw = await _node_ssh_exec(
            self.ip, self.user, self.password, wrapped, timeout,
        )
        if raw is None:
            raise RuntimeError(
                f"Node SSH transport failed for {self.ip} "
                f"(no response — NOT treated as success)"
            )
        marker_idx = raw.rfind(_RC_MARKER)
        if marker_idx == -1:
            # Command ran but the sentinel is absent — anomalous. Refuse to
            # assume success on a path that may gate a destructive write.
            raise RuntimeError(
                f"Node SSH exit-code sentinel missing in response from "
                f"{self.ip} (refusing to assume rc=0)"
            )
        rc_str = raw[marker_idx + len(_RC_MARKER):].splitlines()[0].strip()
        try:
            rc = int(rc_str)
        except ValueError as e:
            raise RuntimeError(
                f"Node SSH exit-code sentinel unparseable ({rc_str!r}) "
                f"from {self.ip}"
            ) from e
        # Strip the sentinel + the blank line we injected before it.
        body = raw[:marker_idx]
        if body.endswith("\n"):
            body = body[:-1]
        if body.endswith("\n"):
            body = body[:-1]
        return rc, body

    async def exec_command(self, cmd: str, timeout: float = 30.0) -> tuple[int, str]:
        if not self._connected:
            raise RuntimeError("Node SSH session not connected")
        return await self._exec_with_rc(cmd, timeout)

    async def exec_streaming(
        self,
        cmd: str,
        on_line: Callable[[str], None] | None = None,
        timeout: float = 600.0,
    ) -> tuple[int, str]:
        """Exec with line callbacks.

        Node ssh_cmd.js returns full output at completion (no incremental
        socket), so `on_line` is invoked per line at the end rather than
        live. This degrades progress *display* only — the safety-critical
        (exit_code, full_output) contract is identical to SSHSession.
        """
        if not self._connected:
            raise RuntimeError("Node SSH session not connected")
        rc, output = await self._exec_with_rc(cmd, timeout)
        if on_line is not None:
            for line in output.split("\n"):
                on_line(line)
        return rc, output

    async def upload_bytes(
        self,
        data: bytes,
        remote_path: str,
        mode: int = 0o644,
    ) -> None:
        if not self._connected:
            raise RuntimeError("Node SSH session not connected")
        import tempfile
        from pathlib import Path as _P
        tmp = None
        try:
            with tempfile.NamedTemporaryFile(delete=False) as fh:
                fh.write(data)
                tmp = fh.name
            ok = await _node_sftp_put(
                self.ip, self.user, self.password, tmp, remote_path,
                max(self.timeout, 60.0),
            )
            if not ok:
                raise RuntimeError(
                    f"Node SFTP upload failed to {self.ip}:{remote_path}"
                )
            # Integrity gate: a short/garbled payload to a flash path is
            # catastrophic — verify the remote size matches before chmod.
            rc, sz = await self._exec_with_rc(
                f"wc -c < {_quote_remote_path(remote_path)} 2>/dev/null || echo -1", 30.0,
            )
            if rc != 0 or sz.strip() != str(len(data)):
                raise RuntimeError(
                    f"Node upload size mismatch on {self.ip}:{remote_path} "
                    f"(remote={sz.strip()!r} expected={len(data)})"
                )
            rc, _ = await self._exec_with_rc(
                f"chmod {oct(mode)[2:]} {_quote_remote_path(remote_path)}", 15.0,
            )
            if rc != 0:
                raise RuntimeError(
                    f"chmod failed on {self.ip}:{remote_path} (rc={rc})"
                )
            log.debug(
                f"Uploaded {len(data)} bytes via Node SFTP to "
                f"{self.ip}:{remote_path}"
            )
        finally:
            if tmp:
                try:
                    _P(tmp).unlink()
                except OSError:
                    pass

    async def upload_file(self, local_path: str, remote_path: str) -> None:
        if not self._connected:
            raise RuntimeError("Node SSH session not connected")
        from pathlib import Path as _P
        ok = await _node_sftp_put(
            self.ip, self.user, self.password, local_path, remote_path,
            max(self.timeout, 60.0),
        )
        if not ok:
            raise RuntimeError(
                f"Node SFTP upload failed: {local_path} -> "
                f"{self.ip}:{remote_path}"
            )
        local_sz = _P(local_path).stat().st_size
        rc, sz = await self._exec_with_rc(
            f"wc -c < {_quote_remote_path(remote_path)} 2>/dev/null || echo -1", 30.0,
        )
        if rc != 0 or sz.strip() != str(local_sz):
            raise RuntimeError(
                f"Node upload size mismatch on {self.ip}:{remote_path} "
                f"(remote={sz.strip()!r} expected={local_sz})"
            )
        log.debug(f"Uploaded {local_path} to {self.ip}:{remote_path}")
