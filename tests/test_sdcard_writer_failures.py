"""Measured write accounting survives failed verification and disk cleanup."""
from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import sdcard_writer


CASES = [(platform, fault)
         for platform in ("linux", "macos", "windows")
         for fault in ("cache_preparation", "readback_closed", "readback_eof", "copy_partial")]
CASES += [("windows", fault) for fault in (
    "online_false", "online_raises", "partial_online_false", "partial_online_raises")]


class PartialDestination:
    def __init__(self, handle, allowed):
        self.handle = handle
        self.allowed = allowed
        self.written = 0

    def __getattr__(self, name):
        return getattr(self.handle, name)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.handle.close()

    def write(self, value):
        if self.written >= self.allowed:
            raise OSError("injected partial-copy device failure")
        count = self.handle.write(value[:self.allowed - self.written])
        self.written += count
        return count


def run_real_workers(coroutine):
    loop = asyncio.new_event_loop()
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    loop.set_default_executor(executor)

    def pulse():
        loop.call_later(0.005, pulse)

    loop.call_soon(pulse)
    try:
        return loop.run_until_complete(coroutine)
    finally:
        executor.shutdown(wait=True)
        loop.close()


@pytest.mark.parametrize("platform,fault", CASES)
def test_failure_keeps_measured_copy_count_and_honest_verification_scope(
    tmp_path, monkeypatch, platform, fault,
):
    body = bytes(range(256)) * 32
    image, card = tmp_path / "source.img", tmp_path / "card.img"
    image.write_bytes(body)
    card.write_bytes(b"\xa5" * (2 * len(body)))
    device = r"\\.\PhysicalDrive9" if platform == "windows" else str(card)
    monkeypatch.setattr(sdcard_writer, "probe_device", lambda *_: (2 * len(body), False))
    monkeypatch.setattr(sdcard_writer, "_windows_dismount_volumes", lambda *_: [])
    monkeypatch.setattr(sdcard_writer.subprocess, "run",
                        lambda *_, **__: SimpleNamespace(returncode=0, stdout="", stderr=""))
    states = []

    def disk_offline(_number, offline):
        states.append(offline)
        if not offline and fault.endswith("online_raises"):
            raise OSError("injected online-cleanup failure")
        return not (not offline and fault.endswith("online_false")), "fixture disk state"

    monkeypatch.setattr(sdcard_writer, "_windows_disk_offline", disk_offline)
    original_open = sdcard_writer._open_destination
    original_prepare = sdcard_writer._prepare_readback_cache
    handles, progress = {}, []
    partial = fault == "copy_partial" or fault.startswith("partial_")

    def destination(_device, _identity):
        handle = original_open(str(card), None)
        handles["destination"] = handle
        return PartialDestination(handle, 1536) if partial else handle

    def prepare(handle, size, selected_platform):
        # The production copy and fsync have completed before this callback.
        assert progress[-1] == len(body)
        assert card.read_bytes()[:len(body)] == body
        if fault == "cache_preparation":
            raise OSError("injected readback-cache preparation failure")
        if fault == "readback_closed":
            handle.close()
            return "fixture closed the destination after copying"
        if fault == "readback_eof":
            handle.truncate(len(body) - 1)
            return "fixture shortened the destination after copying"
        return original_prepare(handle, size, selected_platform)

    monkeypatch.setattr(sdcard_writer, "_open_destination", destination)
    monkeypatch.setattr(sdcard_writer, "_prepare_readback_cache", prepare)
    result = run_real_workers(sdcard_writer.write_sdcard(
        image, device, platform=platform, yes=True, verify=True, chunk_size_bytes=512,
        expected_sha256=hashlib.sha256(body).hexdigest(),
        progress=lambda count, _size: progress.append(count),
    ))
    assert result.success is False
    expected_count = 1536 if partial else len(body)
    assert progress[-1] == expected_count
    assert result.bytes_written == expected_count
    assert result.manifest["bytes_written"] == expected_count
    assert handles["destination"].closed
    assert image.read_bytes() == body
    if partial:
        assert card.read_bytes()[:1536] == body[:1536]
        assert card.read_bytes()[1536:] == b"\xa5" * (2 * len(body) - 1536)
    elif fault != "readback_eof":
        assert card.read_bytes()[:len(body)] == body
    if fault.startswith("online_"):
        expected_scope = "full_image_sha256"
        assert result.sha256_match is True
        assert result.sha256_readback == hashlib.sha256(body).hexdigest()
    else:
        expected_scope = ("full_image_sha256_incomplete" if fault.startswith("readback_")
                          else "not_performed")
        assert result.sha256_match is None
        assert result.sha256_readback is None
    assert result.verification_scope == expected_scope
    assert result.plan["verification_scope"] == expected_scope
    assert result.plan["io_notes"]
    assert not sdcard_writer.full_image_readback_verified(result)
    if platform == "windows":
        assert states == [True, False]
        assert any("online" in value for value in result.plan["io_notes"])
    if partial and "online_" in fault:
        assert any("partial-copy device failure" in value for value in result.errors)
        assert any("online" in value for value in result.errors)
