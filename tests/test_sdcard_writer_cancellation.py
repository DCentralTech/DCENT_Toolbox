"""Cancellation retains actual SD I/O workers and their temporary-file handles."""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import threading
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import sdcard_writer


async def _eventually(predicate):
    # Timer-driven polling also works on hosts that cannot wake asyncio's
    # self-pipe from an executor thread. Ordering depends on the predicate.
    for _ in range(1000):
        if predicate():
            return
        await asyncio.sleep(0.005)
    raise AssertionError("worker/task did not reach the required state")


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
@pytest.mark.parametrize("phase", ["copy", "readback"])
@pytest.mark.parametrize("worker_error", [False, True])
@pytest.mark.parametrize("cancel_all", [False, True])
def test_cancel_drains_worker_before_closing_handles_or_restoring_disk(
    tmp_path, monkeypatch, platform, phase, worker_error, cancel_all,
):
    image = tmp_path / "source.img"
    image.write_bytes(bytes(range(256)) * 32)
    card = tmp_path / "card.img"
    card.write_bytes(b"\xa5" * (image.stat().st_size + 1024))
    device = r"\\.\PhysicalDrive9" if platform == "windows" else str(card)
    monkeypatch.setattr(sdcard_writer, "probe_device", lambda *_: (card.stat().st_size, False))
    monkeypatch.setattr(sdcard_writer, "_windows_dismount_volumes", lambda *_: [])
    monkeypatch.setattr(
        sdcard_writer.subprocess, "run",
        lambda *_, **__: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    disk_states = []

    def disk_offline(number, offline):
        disk_states.append(offline)
        return True, "temporary-file fixture"

    monkeypatch.setattr(sdcard_writer, "_windows_disk_offline", disk_offline)
    handles = {}
    original_source = sdcard_writer._open_source_image
    original_destination = sdcard_writer._open_destination

    def open_source(path):
        source, metadata = original_source(path)
        handles["source"] = source
        return source, metadata

    def open_destination(path, identity):
        assert path == device
        destination = original_destination(str(card), None)
        handles["destination"] = destination
        return destination

    monkeypatch.setattr(sdcard_writer, "_open_source_image", open_source)
    monkeypatch.setattr(sdcard_writer, "_open_destination", open_destination)
    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    operations = []
    context_value = contextvars.ContextVar("sd_writer_test_context", default=None)
    expected_context = object()
    operation_name = "_stream_copy_blocking" if phase == "copy" else "_hash_written_image"
    original_operation = getattr(sdcard_writer, operation_name)

    def paused_operation(*args):
        operations.append((threading.get_ident(), context_value.get()))
        context_value.set("worker mutation must remain in its copied context")
        started.set()
        try:
            assert release.wait(10), "test did not release the actual I/O worker"
            assert not handles["source"].closed
            assert not handles["destination"].closed
            if worker_error:
                raise OSError("worker failed after cancellation")
            return original_operation(*args)
        finally:
            finished.set()

    monkeypatch.setattr(sdcard_writer, operation_name, paused_operation)

    async def scenario():
        context_value.set(expected_context)
        task = asyncio.create_task(sdcard_writer.write_sdcard(
            image, device, platform=platform, yes=True, chunk_size_bytes=512,
        ))
        try:
            await _eventually(started.is_set)
            assert len(operations) == 1
            assert operations[0][0] != threading.get_ident()
            assert operations[0][1] is expected_context
            assert context_value.get() is expected_context
            # A second cancellation must not interrupt the drain or close the
            # handles still in use by the worker. Check each delivered request.
            for _ in range(3):
                targets = (asyncio.all_tasks() - {asyncio.current_task()}
                           if cancel_all else {task})
                for target in targets:
                    target.cancel()
                await asyncio.sleep(0)
                assert not task.done(), "cancellation returned while raw I/O was still running"
                assert not handles["source"].closed
                assert not handles["destination"].closed
                if platform == "windows":
                    assert disk_states == [True], "disk restored before its worker stopped"
            release.set()
            await _eventually(task.done)
            with pytest.raises(asyncio.CancelledError):
                await task
            assert finished.is_set()
            assert handles["source"].closed
            assert handles["destination"].closed
            if platform == "windows":
                assert disk_states == [True, False]
            if not worker_error:
                assert card.read_bytes()[:image.stat().st_size] == image.read_bytes()
        finally:
            release.set()
            await _eventually(finished.is_set)
            if not task.done():
                await _eventually(task.done)
            if task.done() and not task.cancelled():
                task.exception()

    # Exercise real executor workers. Explicit executor ownership
    # avoids asyncio.run's unrelated default-executor-shutdown helper thread
    # on managed hosts with restricted self-pipe wakeups.
    loop = asyncio.new_event_loop()
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    loop.set_default_executor(executor)
    loop_errors = []
    loop.set_exception_handler(lambda _loop, context: loop_errors.append(context))
    try:
        loop.run_until_complete(scenario())
    finally:
        release.set()
        executor.shutdown(wait=True)
        loop.close()
    assert not loop_errors
