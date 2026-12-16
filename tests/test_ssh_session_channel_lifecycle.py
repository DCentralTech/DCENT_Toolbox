"""Exercise persistent SSH channels over private local byte streams.

The real Paramiko protocol, SSH flow-control windows, stdout/stderr streams
and channel close messages execute. This is no Dropbear, SFTP, remote-shell
or physical-miner qualification. POSIX uses anonymous pipes (no sockets);
Windows uses a local socket pair because select() cannot poll pipes there.
"""
from __future__ import annotations

import asyncio
import os
import select
import socket
import threading
import time

import paramiko
import pytest

from dcent_toolbox.transport.ssh_session import SSHSession


class PipeEndpoint:
    """Paramiko's socket-like interface over ordinary anonymous pipe FDs."""
    def __init__(self, read_fd, write_fd):
        self.read_fd, self.write_fd = read_fd, write_fd
        self.timeout = None
        self.closed = False
        os.set_blocking(read_fd, False)
        os.set_blocking(write_fd, False)

    def settimeout(self, timeout):
        self.timeout = timeout

    def send(self, data):
        if not select.select([], [self.write_fd], [], self.timeout)[1]:
            raise socket.timeout()
        return os.write(self.write_fd, data)

    def recv(self, length):
        if not select.select([self.read_fd], [], [], self.timeout)[0]:
            raise socket.timeout()
        return os.read(self.read_fd, length)

    def close(self):
        if self.closed:
            return
        self.closed = True
        for fd in (self.read_fd, self.write_fd):
            try:
                os.close(fd)
            except OSError:
                pass

    def getpeername(self):
        return ("TEST-PIPE", 0)

    @property
    def _closed(self):
        return self.closed


class Server(paramiko.ServerInterface):
    def __init__(self, handler):
        self.handler = handler
        self.workers = []
        self.channels = []
        self.accepted = []

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if (username, password) == ("TEST", "TEST") else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        self.channels.append(channel)

        def execute():
            try:
                self.handler(channel, command)
            except (EOFError, OSError):
                pass  # The client deliberately closes timeout/cancelled channels.
            finally:
                channel.close()

        worker = threading.Thread(target=execute, daemon=True)
        self.workers.append(worker)
        worker.start()
        return True


@pytest.fixture
def pair():
    pairs = []

    def create(handler):
        if os.name == "nt":
            left, right = socket.socketpair()
        else:
            read_left, write_right = os.pipe()
            read_right, write_left = os.pipe()
            left = PipeEndpoint(read_left, write_left)
            right = PipeEndpoint(read_right, write_right)
        server = paramiko.Transport(left)
        server.add_server_key(paramiko.RSAKey.generate(2048))
        interface = Server(handler)
        started = threading.Event()
        startup_errors = []

        def serve():
            try:
                server.start_server(server=interface)
                started.set()
                while server.is_active():
                    channel = server.accept(timeout=.05)
                    if channel is not None:
                        interface.accepted.append(channel)
            except Exception as error:
                startup_errors.append(error)
                started.set()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        transport = paramiko.Transport(right)
        transport.start_client(timeout=3)
        assert started.wait(3) and not startup_errors
        transport.auth_password("TEST", "TEST")
        client = paramiko.SSHClient()
        client._transport = transport
        session = SSHSession("TEST-PIPE")
        session._client = client
        pairs.append((session, server, interface, thread))
        return session, interface

    yield create
    for session, server, interface, thread in pairs:
        session.close()
        server.close()
        thread.join(timeout=3)
        for worker in interface.workers:
            worker.join(timeout=3)
            assert not worker.is_alive(), "test SSH worker was not retired"
        assert not thread.is_alive(), "test SSH server was not retired"


def run_bounded(session, operation, seconds=2):
    async def run():
        # Some managed runners prohibit even asyncio's local socket-pair
        # wakeup write. A timer keeps its selector polling for completed
        # worker callbacks; SSH bytes still use only the pipes above.
        loop = asyncio.get_running_loop()

        def poll_callbacks():
            loop.call_later(.005, poll_callbacks)

        loop.call_later(.005, poll_callbacks)
        try:
            return await asyncio.wait_for(operation, timeout=seconds)
        finally:
            session.close()  # Also bounds the old implementation's leaked worker.
    return asyncio.run(run())


@pytest.mark.parametrize("method", ["exec_command", "exec_streaming"])
def test_stderr_larger_than_ssh_window_cannot_deadlock_stdout(pair, method):
    def handler(channel, command):
        assert command == b"TEST-STDERR-WINDOW"
        channel.sendall_stderr(b"E" * (3 * 1024 * 1024))
        channel.sendall(b"DCENT_EXIT=7\n")
        channel.send_exit_status(19)

    session, _ = pair(handler)
    rc, stdout = run_bounded(session, getattr(session, method)("TEST-STDERR-WINDOW", timeout=1))
    assert rc == 19
    assert stdout.strip() == "DCENT_EXIT=7"
    assert "E" * 10 not in stdout  # Source probes retain stdout-only grammar.


def silent(channel, command):
    while not channel.closed:
        time.sleep(.01)


def wait_peer_closed(channel):
    # Local retirement is immediate; the peer's transport thread observes its
    # EOF/close asynchronously. Allow a bounded teardown observation window.
    deadline = time.monotonic() + .5
    while not channel.closed and time.monotonic() < deadline:
        time.sleep(.005)
    assert channel.closed


def test_stream_timeout_closes_channel_at_one_wall_deadline(pair):
    session, interface = pair(silent)
    started = time.monotonic()
    result = run_bounded(session, session.exec_streaming("TEST-SILENT", timeout=.15), seconds=1)
    assert result == (-1, "Execution timed out")
    assert time.monotonic() - started < .9
    assert len(interface.channels) == 1
    wait_peer_closed(interface.channels[0])


@pytest.mark.parametrize("method", ["exec_command", "exec_streaming"])
def test_cancel_retires_connection_until_caller_reconnects(pair, method):
    def handler(channel, command):
        if command == b"TEST-REUSE":
            channel.sendall(b"REUSED\n")
            time.sleep(.05)
            channel.send_exit_status(23)
        else:
            silent(channel, command)

    session, interface = pair(handler)

    async def run():
        task = asyncio.create_task(getattr(session, method)("TEST-CANCEL", timeout=30))
        while not interface.channels:
            await asyncio.sleep(.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        deadline = time.monotonic() + .5
        while not interface.channels[0].closed and time.monotonic() < deadline:
            await asyncio.sleep(.01)
        assert interface.channels[0].closed
        assert not session.is_connected
        with pytest.raises(RuntimeError, match="not connected"):
            await session.exec_command("TEST-REUSE", timeout=1)

    # Baseline would leave its worker alive until session.close; the finally
    # bounds that reproduction even when the assertion above fails.
    run_bounded(session, run())


@pytest.mark.parametrize("error_class", [ValueError, TypeError, TimeoutError])
def test_callback_exception_closes_channel_and_propagates(pair, error_class):
    def handler(channel, command):
        channel.sendall(b"PROGRESS\n")
        silent(channel, command)

    session, interface = pair(handler)

    def refuse(line):
        raise error_class("TEST callback refused")

    async def run():
        with pytest.raises(error_class, match="TEST callback refused"):
            await session.exec_streaming("TEST-CALLBACK", on_line=refuse, timeout=30)
        deadline = time.monotonic() + .5
        while not interface.channels[0].closed and time.monotonic() < deadline:
            await asyncio.sleep(.01)
        assert interface.channels[0].closed
        assert not session.is_connected

    run_bounded(session, run())


def test_stream_decoder_preserves_utf8_split_between_ssh_packets(pair):
    def handler(channel, command):
        channel.sendall(b"\xe2")
        time.sleep(.2)
        channel.sendall(b"\x82\xac\nTAIL")
        channel.send_exit_status(0)

    session, _ = pair(handler)
    lines = []
    rc, output = run_bounded(session, session.exec_streaming("TEST-UTF8", on_line=lines.append, timeout=1))
    assert rc == 0 and output.splitlines() == ["€", "TAIL"]
    assert lines == ["€", "TAIL"]


def test_progress_does_not_renew_the_wall_deadline(pair):
    def handler(channel, command):
        while not channel.closed:
            channel.sendall(b"PROGRESS\n")
            time.sleep(.025)

    session, interface = pair(handler)
    lines = []
    started = time.monotonic()
    result = run_bounded(session, session.exec_streaming("TEST-CHATTY", on_line=lines.append, timeout=.2))
    assert result == (-1, "Execution timed out")
    assert lines and all(line == "PROGRESS" for line in lines)
    assert time.monotonic() - started < .9
    assert interface.channels[0].closed


def test_simple_command_timeout_closes_channel_and_raises(pair):
    session, interface = pair(silent)
    with pytest.raises(TimeoutError):
        run_bounded(session, session.exec_command("TEST-SILENT", timeout=.15))
    wait_peer_closed(interface.channels[0])


def test_missing_remote_exit_status_never_becomes_success(pair):
    def handler(channel, command):
        channel.sendall(b"PARTIAL READBACK\n")
        time.sleep(.05)  # Let the server publish exec-request acceptance.
        # This peer closes with no SSH exit-status message.

    session, _ = pair(handler)
    rc, output = run_bounded(session, session.exec_streaming("TEST-LOST-OUTCOME", timeout=1))
    assert rc == -1
    assert output.strip() == "PARTIAL READBACK"


@pytest.mark.parametrize("method", ["exec_command", "exec_streaming"])
def test_exit_status_before_peer_eof_does_not_truncate_final_output(pair, method):
    def handler(channel, command):
        channel.send_exit_status(31)
        time.sleep(.15)  # Status is observable while both data buffers are empty.
        channel.sendall_stderr(b"E" * (3 * 1024 * 1024))
        channel.sendall(b"FINAL READBACK\n")
        channel.shutdown_write()

    session, _ = pair(handler)
    rc, output = run_bounded(session, getattr(session, method)("TEST-STATUS-BEFORE-EOF", timeout=1))
    assert rc == 31 and output == "FINAL READBACK\n"


def test_exit_status_without_peer_eof_does_not_establish_complete_output(pair):
    def handler(channel, command):
        channel.send_exit_status(0)
        silent(channel, command)

    session, interface = pair(handler)
    result = run_bounded(session, session.exec_streaming("TEST-NO-EOF", timeout=.2))
    assert result == (-1, "Execution timed out")
    wait_peer_closed(interface.channels[0])


def test_completed_commands_preserve_connection_reuse(pair):
    def handler(channel, command):
        channel.sendall(command + b"\n")
        time.sleep(.05)
        channel.send_exit_status(23)

    session, interface = pair(handler)

    async def run():
        assert await session.exec_command("FIRST", timeout=1) == (23, "FIRST\n")
        assert session.is_connected
        assert await session.exec_streaming("SECOND", timeout=1) == (23, "SECOND\n")
        assert session.is_connected and len(interface.channels) == 2

    run_bounded(session, run())


def test_stalled_rekey_cannot_hold_timeout_cleanup_or_allow_connection_reuse(pair):
    session, interface = pair(silent)
    transport = session._client.get_transport()

    async def run():
        task = asyncio.create_task(session.exec_streaming("TEST-REKEY-STALLED", timeout=.2))
        while not interface.channels:
            await asyncio.sleep(.005)
        await asyncio.sleep(.02)  # Exec request acceptance has reached the client.
        # Test-only injection through the real Transport's key-exchange gate.
        # Production transport timeouts are never changed to obtain a pass.
        transport.clear_to_send_timeout = .7
        transport.clear_to_send.clear()
        started = time.monotonic()
        assert await task == (-1, "Execution timed out")
        assert time.monotonic() - started < .45
        assert not session.is_connected and not transport.is_active()
        deadline = time.monotonic() + .3
        while not interface.channels[0].closed and time.monotonic() < deadline:
            await asyncio.sleep(.005)
        assert interface.channels[0].closed

    run_bounded(session, run())


def test_cancel_does_not_close_a_replacement_connection(pair):
    session, interface = pair(silent)
    replacement, _ = pair(silent)
    previous_transport = session._client.get_transport()

    async def run():
        task = asyncio.create_task(session.exec_streaming("TEST-REPLACED", timeout=30))
        while not interface.channels:
            await asyncio.sleep(.005)
        session._client = replacement._client
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not previous_transport.is_active()
        assert session.is_connected and replacement.is_connected

    run_bounded(session, run())
