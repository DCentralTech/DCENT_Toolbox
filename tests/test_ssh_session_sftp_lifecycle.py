"""Real SFTP protocol/worker custody over POSIX pipes or Windows socketpair.

No miner or vendor server executes here. The separate reviewed ARM guest
counterexample/rerun provides that qualification. These peers use actual
Paramiko authentication, SFTP requests, owned local files and channel cleanup.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import functools
import os
import socket
import threading
import time

import paramiko
import pytest

from dcent_toolbox.transport import ssh_session
from dcent_toolbox.transport.ssh_session import SSHSession
from tests.test_ssh_session_channel_lifecycle import PipeEndpoint, Server


REMOTE = "/tmp/TEST.bin"


class Target:
    def __init__(self, path, hold_writes=False, hold_setup=False):
        self.path = path
        self.hold_writes = hold_writes
        self.hold_setup = hold_setup
        self.release = threading.Event()
        self.write_started = threading.Event()
        self.setup_started = threading.Event()
        self.handlers = []
        self.opens = 0
        self.chmod_modes = []
        self.exec_commands = []
        self.client_transport = None


class FileHandle(paramiko.SFTPHandle):
    def __init__(self, flags, target, file):
        super().__init__(flags)
        self.target = target
        self.writefile = file

    def write(self, offset, data):
        self.target.write_started.set()
        if self.target.hold_writes:
            if not self.target.release.wait(5):
                return paramiko.SFTP_FAILURE
        return super().write(offset, data)

    def stat(self):
        return paramiko.SFTPAttributes.from_stat(os.fstat(self.writefile.fileno()))


class Files(paramiko.SFTPServerInterface):
    def __init__(self, server, target):
        super().__init__(server)
        self.target = target

    def open(self, path, flags, attr):
        if path != REMOTE:
            return paramiko.SFTP_PERMISSION_DENIED
        self.target.opens += 1
        try:
            fd = os.open(self.target.path, flags, 0o600)
            return FileHandle(flags, self.target, os.fdopen(fd, "wb", buffering=0))
        except OSError as error:
            return paramiko.SFTPServer.convert_errno(error.errno)

    def stat(self, path):
        if path != REMOTE:
            return paramiko.SFTP_PERMISSION_DENIED
        try:
            return paramiko.SFTPAttributes.from_stat(self.target.path.stat())
        except OSError as error:
            return paramiko.SFTPServer.convert_errno(error.errno)

    def chattr(self, path, attr):
        if path != REMOTE:
            return paramiko.SFTP_PERMISSION_DENIED
        if attr.st_mode is not None:
            self.target.chmod_modes.append(attr.st_mode)
            os.chmod(self.target.path, attr.st_mode)
        return paramiko.SFTP_OK


class SFTPServer(paramiko.SFTPServer):
    def __init__(self, *args, target, **kwargs):
        super().__init__(*args, sftp_si=Files, target=target, **kwargs)
        target.handlers.append(self)


class Interface(Server):
    def __init__(self, target):
        self.target = target

        def execute(channel, command):
            # The transport sends request-success after this callback starts
            # its handler. Observe that real ACK before finishing a tiny exec,
            # avoiding a fixture close racing the client's request handshake.
            deadline = time.monotonic() + 2
            while True:
                peer = target.client_transport._channels.get(channel.remote_chanid)
                if peer is not None and peer.event_ready:
                    break
                if peer is not None and peer.closed:
                    return
                assert time.monotonic() < deadline
                time.sleep(.001)
            target.exec_commands.append(command)
            if command.startswith(b"wc -c < "):
                size = target.path.stat().st_size if target.path.exists() else -1
                channel.sendall(str(size).encode() + b"\n")
            else:
                assert command == b"TEST-REUSE"
                channel.sendall(b"REUSED\n")
            channel.send_exit_status(0)

        super().__init__(execute)

    def check_channel_subsystem_request(self, channel, name):
        self.channels.append(channel)
        self.target.setup_started.set()
        if self.target.hold_setup and not self.target.release.wait(5):
            return False
        return super().check_channel_subsystem_request(channel, name)


@pytest.fixture
def peers(tmp_path):
    owned = []

    def create(*, hold_writes=False, hold_setup=False):
        target = Target(tmp_path / ("remote-" + str(len(owned))), hold_writes, hold_setup)
        if os.name == "nt":
            left, right = socket.socketpair()
        else:
            read_left, write_right = os.pipe()
            read_right, write_left = os.pipe()
            left = PipeEndpoint(read_left, write_left)
            right = PipeEndpoint(read_right, write_right)
        server = paramiko.Transport(left)
        server.add_server_key(paramiko.RSAKey.generate(2048))
        server.set_subsystem_handler("sftp", SFTPServer, target=target)
        interface = Interface(target)
        started = threading.Event()
        errors = []

        def serve():
            try:
                server.start_server(server=interface)
                started.set()
                while server.is_active():
                    channel = server.accept(timeout=.05)
                    if channel is not None:
                        interface.accepted.append(channel)
            except (EOFError, OSError):
                pass
            except Exception as error:
                errors.append(error)
            finally:
                started.set()

        thread = threading.Thread(target=serve, daemon=False)
        thread.start()
        transport = paramiko.Transport(right)
        target.client_transport = transport
        transport.start_client(timeout=3)
        assert started.wait(3) and not errors
        transport.auth_password("TEST", "TEST")
        client = paramiko.SSHClient()
        client._transport = transport
        session = SSHSession("TEST-PIPE")
        session._client = client
        owned.append((session, transport, server, interface, target, thread, errors))
        return session, transport, target

    yield create
    for session, transport, server, interface, target, thread, errors in owned:
        target.release.set()
        session.close()
        transport.close()  # Also owns an original client replaced by the case.
        server.close()
        thread.join(timeout=3)
        for worker in interface.workers + target.handlers:
            worker.join(timeout=3)
            assert not worker.is_alive(), "SFTP fixture worker not retired"
        assert not thread.is_alive() and not errors


class Workers(concurrent.futures.ThreadPoolExecutor):
    def __init__(self, count=4):
        super().__init__(max_workers=count)
        self.uploads = []

    def submit(self, function, /, *args, **kwargs):
        original = function
        if isinstance(function, functools.partial) and function.args:
            original = function.args[0]
        future = super().submit(function, *args, **kwargs)
        if getattr(original, "__name__", "") in ("_upload_sftp", "_upload"):
            self.uploads.append(future)
        return future


def run(coro):
    # Keep Python3.9 support and avoid Proactor teardown on Windows. POSIX's
    # managed runner blocks asyncio's wakeup socket writes, so poll callbacks.
    loop = asyncio.SelectorEventLoop() if os.name == "nt" else asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def poll():
        loop.call_later(.005, poll)

    loop.call_later(.005, poll)
    try:
        return loop.run_until_complete(asyncio.wait_for(coro, 8))
    finally:
        loop.run_until_complete(loop.shutdown_asyncgens())
        loop.run_until_complete(loop.shutdown_default_executor())
        loop.close()
        asyncio.set_event_loop(None)


async def until(predicate, seconds=2):
    deadline = time.monotonic() + seconds
    while not predicate():
        assert time.monotonic() < deadline, "bounded observation did not arrive"
        await asyncio.sleep(.005)


def upload(session, api, local_file, data):
    if api == "bytes":
        return session.upload_bytes(data, REMOTE, mode=0o640)
    return session.upload_file(str(local_file), REMOTE)


@pytest.fixture
def payload(tmp_path):
    body = bytes(range(256)) * 512
    path = tmp_path / "local.bin"
    path.write_bytes(body)
    return path, body


@pytest.fixture
def forbid_fallback(monkeypatch):
    calls = []

    async def forbidden(*args, **kwargs):
        calls.append(True)
        raise AssertionError("Node fallback escaped SFTP custody")

    monkeypatch.setattr(ssh_session, "_node_sftp_put", forbidden)
    return calls


@pytest.mark.parametrize("api", ["bytes", "file"])
def test_normal_sftp_preserves_verified_bytes_and_connection(peers, payload, forbid_fallback, api):
    session, transport, target = peers()
    local, data = payload

    async def exercise():
        try:
            await upload(session, api, local, data)
            assert target.path.read_bytes() == data
            assert any(command.startswith(b"wc -c < ") for command in target.exec_commands)
            assert session.is_connected and transport.is_active()
            assert await session.exec_command("TEST-REUSE", timeout=1) == (0, "REUSED\n")
            if api == "bytes":
                assert target.chmod_modes == [0o640]
        finally:
            session.close()

    run(exercise())
    assert not forbid_fallback


@pytest.mark.parametrize("api", ["bytes", "file"])
@pytest.mark.parametrize("phase", ["write", "setup"])
def test_cancel_retires_exact_sftp_worker_connection(peers, payload, forbid_fallback, api, phase):
    session, transport, target = peers(hold_writes=phase == "write", hold_setup=phase == "setup")
    local, data = payload

    async def exercise():
        workers = Workers()
        asyncio.get_running_loop().set_default_executor(workers)
        task = asyncio.create_task(upload(session, api, local, data))
        try:
            event = target.write_started if phase == "write" else target.setup_started
            await until(event.is_set)
            assert len(workers.uploads) == 1 and workers.uploads[0].running()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert not session.is_connected and not transport.is_active()
            assert workers.uploads[0].done()
            target.release.set()
            await until(workers.uploads[0].done)
        finally:
            target.release.set()
            transport.close()
            session.close()
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    run(exercise())
    assert not forbid_fallback


@pytest.mark.parametrize("api", ["bytes", "file"])
def test_cancel_during_stalled_rekey_bounds_cleanup(peers, payload, forbid_fallback, api):
    session, transport, target = peers(hold_writes=True)
    local, data = payload

    async def exercise():
        workers = Workers()
        asyncio.get_running_loop().set_default_executor(workers)
        task = asyncio.create_task(upload(session, api, local, data))
        try:
            await until(target.write_started.is_set)
            # Owned TEST transport only: make a failed teardown bounded on an
            # old implementation; production never changes this timeout.
            transport.clear_to_send_timeout = .7
            transport.clear_to_send.clear()
            started = time.monotonic()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert time.monotonic() - started < .45
            assert not transport.is_active() and not session.is_connected
            assert workers.uploads[0].done()
            target.release.set()
            await until(workers.uploads[0].done)
        finally:
            target.release.set()
            transport.close()
            session.close()

    run(exercise())
    assert not forbid_fallback


@pytest.mark.parametrize("api", ["bytes", "file"])
@pytest.mark.parametrize("cancel", [False, True])
def test_queued_upload_cannot_follow_replacement_client(peers, payload, forbid_fallback, api, cancel):
    session, original, old_target = peers()
    replacement, new_transport, new_target = peers()
    local, data = payload

    async def exercise():
        workers = Workers(count=1)
        asyncio.get_running_loop().set_default_executor(workers)
        release = threading.Event()
        entered = threading.Event()

        def occupy():
            entered.set()
            release.wait(5)

        blocker = workers.submit(occupy)
        task = None
        try:
            await until(entered.is_set)
            task = asyncio.create_task(upload(session, api, local, data))
            await until(lambda: len(workers.uploads) == 1)
            session._client = replacement._client
            if cancel:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                release.set()
                with pytest.raises(RuntimeError, match="connection changed"):
                    await task
            assert not original.is_active()
            assert session._client is replacement._client and new_transport.is_active()
            release.set()
            await until(lambda: blocker.done() and workers.uploads[0].done())
            assert old_target.opens == new_target.opens == 0
            assert await session.exec_command("TEST-REUSE", timeout=1) == (0, "REUSED\n")
        finally:
            release.set()
            original.close()
            new_transport.close()
            session.close()
            if task is not None and not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    run(exercise())
    assert not forbid_fallback


@pytest.mark.parametrize("api", ["bytes", "file"])
def test_active_cancel_preserves_replacement_transport(peers, payload, forbid_fallback, api):
    session, original, target = peers(hold_writes=True)
    replacement, new_transport, new_target = peers()
    local, data = payload

    async def exercise():
        task = asyncio.create_task(upload(session, api, local, data))
        try:
            await until(target.write_started.is_set)
            # Reusing the same SSHClient object is a separate identity hazard.
            session._client._transport = new_transport
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert not original.is_active() and new_transport.is_active()
            assert session.is_connected and new_target.opens == 0
            target.release.set()
            assert await session.exec_command("TEST-REUSE", timeout=1) == (0, "REUSED\n")
        finally:
            target.release.set()
            original.close()
            new_transport.close()
            session.close()

    run(exercise())
    assert not forbid_fallback


@pytest.mark.parametrize("api", ["bytes", "file"])
@pytest.mark.parametrize("boundary", ["cancel", "connection_changed"])
def test_throwing_close_cannot_escape_into_node_fallback(peers, payload, forbid_fallback, api, boundary):
    session, original, target = peers(hold_writes=True)
    replacement, new_transport, _ = peers()
    local, data = payload
    real_close = original.close

    async def exercise():
        workers = Workers()
        asyncio.get_running_loop().set_default_executor(workers)
        task = asyncio.create_task(upload(session, api, local, data))
        attempts = []

        def throwing_close():
            attempts.append(True)
            raise OSError("controlled close failure before actual retirement")

        try:
            await until(target.write_started.is_set)
            original.close = throwing_close
            if boundary == "cancel":
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                assert session._client is None
                assert workers.uploads[0].running()
            else:
                session._client = replacement._client
                target.release.set()
                with pytest.raises(RuntimeError, match="connection changed"):
                    await task
                assert session._client is replacement._client and new_transport.is_active()
            assert attempts == [True]
            # Deliberately broken close did NOT retire this transport. This
            # case proves typed failure/fallback custody only, not cleanup.
            assert original.is_active() and not forbid_fallback
        finally:
            original.close = real_close
            real_close()
            target.release.set()
            new_transport.close()
            session.close()
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            await until(lambda: all(worker.done() for worker in workers.uploads))

    run(exercise())
    assert not forbid_fallback


def test_repeated_cancel_preserves_original_error_during_bounded_cleanup(peers, payload, forbid_fallback):
    session, transport, target = peers(hold_writes=True)
    local, data = payload
    real_close = transport.close

    async def exercise():
        workers = Workers()
        loop = asyncio.get_running_loop()
        loop.set_default_executor(workers)
        task = asyncio.create_task(upload(session, "bytes", local, data))
        try:
            await until(target.write_started.is_set)

            def throwing_close():
                raise OSError("controlled unresolved retirement")

            transport.close = throwing_close
            task.cancel("first cancellation")
            loop.call_later(.03, task.cancel, "second cancellation")
            started = time.monotonic()
            with pytest.raises(asyncio.CancelledError, match="first cancellation"):
                await task
            assert time.monotonic() - started < .45
            assert session._client is None and transport.is_active()
            assert workers.uploads[0].running()  # Explicitly unresolved control.
        finally:
            transport.close = real_close
            real_close()
            target.release.set()
            session.close()
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            await until(lambda: all(worker.done() for worker in workers.uploads))

    run(exercise())
    assert not forbid_fallback
