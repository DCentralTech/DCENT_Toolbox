"""Tests for `dcent sdcard write` — cross-platform raw SD-image writer.

All destructive paths use ordinary temporary files. We never open a real
block device in tests. The strategy:

* The Linux/macOS pinned-handle stream is exercised against temporary files.
* The Windows path monkey-patches diskpart and redirects the raw-device open.
* Safety probes are stubbed on every platform.
* The hashing helpers are unit-tested directly.

Pre-existing W10-era ``test_install.py`` / ``test_cli.py`` failures
are unrelated to this module.
"""

from __future__ import annotations

import argparse
import asyncio
import errno
import hashlib
import io
import json
import os
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.cli.commands import sdcard as sdcard_cmd
from dcent_toolbox.core import sdcard_writer
from dcent_toolbox.core.sdcard_devices import DeviceDiscoveryError, DeviceSelectionError, SdcardDevice
from dcent_toolbox.core.sdcard_writer import (
    DEFAULT_CHUNK_SIZE_BYTES,
    OVERSIZED_DEVICE_BYTES,
    WriteResult,
    detect_platform,
    write_sdcard,
)


# ----------------------------------------------------------------------
# CLI help / argument parsing
# ----------------------------------------------------------------------


def _build_full_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dcent-test")
    sub = p.add_subparsers(dest="command")
    sdcard_cmd.register(sub)
    return p


def test_write_help_exits_zero(capsys):
    parser = _build_full_parser()
    with pytest.raises(SystemExit) as excinfo:
        parser.parse_args(["sdcard", "write", "--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "--device" in out
    assert "--no-verify" in out
    assert "--yes" in out
    assert "--dry-run" in out
    assert "every image byte" in out


def test_write_requires_device_arg():
    parser = _build_full_parser()
    with pytest.raises(SystemExit):
        # missing --device should be an argparse error
        parser.parse_args(["sdcard", "write", "/tmp/foo.img"])


def test_write_requires_img_positional():
    parser = _build_full_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["sdcard", "write", "--device", "/dev/null"])


# ----------------------------------------------------------------------
# Pure helpers
# ----------------------------------------------------------------------


def test_detect_platform_override_known(monkeypatch):
    assert detect_platform("windows") == "windows"
    assert detect_platform("linux") == "linux"
    assert detect_platform("macos") == "macos"


def test_detect_platform_auto(monkeypatch):
    monkeypatch.setattr(sdcard_writer.platform_module, "system", lambda: "Linux")
    assert detect_platform("auto") == "linux"
    monkeypatch.setattr(sdcard_writer.platform_module, "system", lambda: "Windows")
    assert detect_platform(None) == "windows"
    monkeypatch.setattr(sdcard_writer.platform_module, "system", lambda: "Darwin")
    assert detect_platform("auto") == "macos"


def test_detect_platform_rejects_garbage():
    with pytest.raises(ValueError):
        detect_platform("bsd")


def test_sample_offsets_includes_endpoints():
    image_size = 100 * 1024 * 1024  # 100 MiB
    chunk = 4 * 1024 * 1024
    offsets = sdcard_writer._sample_offsets(image_size, chunk)
    assert 0 in offsets
    # last chunk-aligned offset is (100/4 - 1) * 4 MiB = 96 MiB
    assert 96 * 1024 * 1024 in offsets
    # plus 3 middle samples
    assert len([o for o in offsets if 0 < o < 96 * 1024 * 1024]) >= 1


@pytest.mark.parametrize("image_size", [1, 16, 17, 31, 32, 33, 257])
def test_readback_samples_include_final_image_byte(image_size):
    chunk = 16
    offsets = sdcard_writer._sample_offsets(image_size, chunk)
    assert offsets[0] == 0
    assert all(0 <= offset < image_size for offset in offsets)
    assert any(offset <= image_size - 1 < offset + chunk for offset in offsets)


def test_readback_detects_corruption_in_unaligned_image_tail():
    # The normal 4-MiB verification size with a partial final chunk. This
    # mirrors the actual source/destination readback helper without opening
    # a device or using a mocked hash. Previously only the first chunk was
    # sampled and corruption of this final byte was reported as a match.
    chunk = sdcard_writer.VERIFY_SAMPLE_CHUNK_BYTES
    original = b"\x5a" * (chunk + 257)
    changed = bytearray(original)
    changed[-1] ^= 1
    offsets = sdcard_writer._sample_offsets(len(original), chunk)
    source = sdcard_writer._hash_sample_at_offsets_handle(
        io.BytesIO(original), len(original), offsets, chunk,
    )
    clean = sdcard_writer._hash_sample_at_offsets_handle(
        io.BytesIO(original), len(original), offsets, chunk,
    )
    corrupt = sdcard_writer._hash_sample_at_offsets_handle(
        io.BytesIO(changed), len(changed), offsets, chunk,
    )
    assert source == clean
    assert source != corrupt


@pytest.mark.parametrize("corrupt_tail", [False, True])
def test_guarded_writer_verifies_partial_final_sector(tmp_path, monkeypatch, corrupt_tail):
    size = sdcard_writer.VERIFY_SAMPLE_CHUNK_BYTES + 512
    image = tmp_path / "unaligned-chunk.img"
    image.write_bytes(b"\x5a" * size)
    destination = tmp_path / "temporary-card.img"
    with destination.open("wb") as handle:
        handle.truncate(size + 512)
    monkeypatch.setattr(sdcard_writer, "probe_device", lambda *_: (size + 512, False))
    # Every I/O operation below targets these temporary regular files. Inline
    # dispatch avoids the host's Python 3.14 default-executor shutdown stall;
    # the real guarded writer, copy, hash and readback bodies remain in use.
    async def temporary_file_io(function, *args, **kwargs):
        return function(*args, **kwargs)
    monkeypatch.setattr(asyncio, "to_thread", temporary_file_io)
    copy = sdcard_writer._stream_copy_blocking
    def copy_with_fault(source, target, *args):
        result = copy(source, target, *args)
        if corrupt_tail:
            target.seek(size - 1)
            target.write(b"\x5b")
            target.flush()
        return result
    monkeypatch.setattr(sdcard_writer, "_stream_copy_blocking", copy_with_fault)
    result = asyncio.run(write_sdcard(image, str(destination), platform="linux"))
    assert result.bytes_written == size
    assert result.success is (not corrupt_tail), result.errors
    assert result.sha256_match is (not corrupt_tail)
    if corrupt_tail:
        assert any("post-write full-image SHA256 mismatch" in error for error in result.errors)


@pytest.fixture
def file_backed_writer(tmp_path, monkeypatch):
    """Run all platform writers on regular files, including real sync/hash I/O."""

    async def temporary_file_io(function, *args, **kwargs):
        return function(*args, **kwargs)

    monkeypatch.setattr(asyncio, "to_thread", temporary_file_io)
    monkeypatch.setattr(sdcard_writer, "_windows_dismount_volumes", lambda *_: [])
    monkeypatch.setattr(sdcard_writer, "_windows_disk_offline", lambda *_, **__: (True, "fixture"))
    monkeypatch.setattr(
        sdcard_writer.subprocess, "run",
        lambda *_, **__: types.SimpleNamespace(returncode=0, stdout="", stderr=""),
    )

    def prepare(platform, size):
        image = tmp_path / "source.img"
        image.write_bytes(b"\x5a" * size)
        card = tmp_path / "card.img"
        # Trailing bytes on larger media must remain outside the image hash.
        card.write_bytes(b"\xa5" * (size + 8192))
        device = r"\\.\PhysicalDrive9" if platform == "windows" else str(card)
        monkeypatch.setattr(sdcard_writer, "probe_device", lambda *_: (size + 8192, False))
        original_open = sdcard_writer._open_destination

        def open_card(path, identity):
            assert path == device
            return original_open(str(card), None if platform == "windows" else identity)

        monkeypatch.setattr(sdcard_writer, "_open_destination", open_card)
        return image, card, device

    return prepare


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_full_readback_rejects_corruption_outside_every_old_sample(
    file_backed_writer, monkeypatch, platform,
):
    chunk = sdcard_writer.VERIFY_SAMPLE_CHUNK_BYTES
    size = chunk * 10 + 512
    image, card, device = file_backed_writer(platform, size)
    old_offsets = sdcard_writer._sample_offsets(size, chunk)
    # Select a byte provably outside ALL five regions the old verifier read.
    gap = next(offset for offset in range(0, size, chunk) if offset not in old_offsets) + 37
    assert not any(offset <= gap < offset + chunk for offset in old_offsets)
    copy = sdcard_writer._stream_copy_blocking

    def copy_with_unsampled_corruption(source, destination, *args):
        result = copy(source, destination, *args)
        destination.seek(gap)
        destination.write(b"\x00")
        destination.flush()
        os.fsync(destination.fileno())
        return result

    monkeypatch.setattr(sdcard_writer, "_stream_copy_blocking", copy_with_unsampled_corruption)
    result = asyncio.run(write_sdcard(image, device, platform=platform))
    # The historical test really would have passed for these exact bytes.
    with image.open("rb") as source, card.open("rb") as destination:
        assert sdcard_writer._hash_sample_at_offsets_handle(source, size, old_offsets, chunk) == (
            sdcard_writer._hash_sample_at_offsets_handle(destination, size, old_offsets, chunk)
        )
    assert result.success is False
    assert result.sha256_match is False
    assert result.bytes_written == size
    assert result.verification_scope == "full_image_sha256"
    assert result.plan["readback_bytes"] == size
    assert any("full-image SHA256 mismatch" in error for error in result.errors)


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
@pytest.mark.parametrize("verify", [False, True])
def test_failed_sync_never_accepts_media(file_backed_writer, monkeypatch, platform, verify):
    size = 4096 + 512
    image, _card, device = file_backed_writer(platform, size)

    def media_io_error(_descriptor):
        raise OSError(errno.EIO, "authored media sync failure")

    monkeypatch.setattr(sdcard_writer.os, "fsync", media_io_error)
    result = asyncio.run(write_sdcard(image, device, platform=platform, verify=verify))
    assert result.success is False
    assert result.bytes_written == size
    assert result.sha256_match is None
    assert result.sha256_readback is None
    assert result.verification_scope == "not_performed"
    assert any("durability is unconfirmed" in error and "do not boot" in error for error in result.errors)


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
@pytest.mark.parametrize("fault", ["flush", "read-error", "read-eof", "write-error", "seek"])
def test_destination_failures_preserve_written_count_and_refuse(
    file_backed_writer, monkeypatch, platform, fault,
):
    size = 4096 + 512
    image, _card, device = file_backed_writer(platform, size)
    open_card = sdcard_writer._open_destination

    class FaultyCard:
        def __init__(self, target):
            self.target = target
            self.written = 0

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.target.close()

        def __getattr__(self, name):
            return getattr(self.target, name)

        def seek(self, *args):
            if fault == "seek":
                raise OSError(errno.EIO, "authored seek failure")
            return self.target.seek(*args)

        def write(self, value):
            if fault == "write-error" and self.written:
                raise OSError(errno.EIO, "authored write failure")
            count = self.target.write(value)
            self.written += count
            return count

        def flush(self):
            if fault == "flush":
                raise OSError(errno.EIO, "authored flush failure")
            return self.target.flush()

        def read(self, count):
            if fault == "read-error":
                raise OSError(errno.EIO, "authored read failure")
            if fault == "read-eof":
                return b""
            return self.target.read(count)

    monkeypatch.setattr(
        sdcard_writer, "_open_destination", lambda *args: FaultyCard(open_card(*args)),
    )
    result = asyncio.run(write_sdcard(image, device, platform=platform, chunk_size_bytes=4096))
    assert result.success is False
    assert result.bytes_written == (0 if fault == "seek" else 4096 if fault == "write-error" else size)
    assert result.sha256_match is None
    assert result.sha256_readback is None


@pytest.mark.parametrize("platform", ["linux", "macos", "windows"])
def test_full_readback_matches_standard_digest_and_excludes_larger_card_tail(
    file_backed_writer, platform,
):
    size = 4096 + 512
    image, card, device = file_backed_writer(platform, size)
    result = asyncio.run(write_sdcard(image, device, platform=platform, chunk_size_bytes=4096))
    assert result.success is True, result.errors
    assert result.sha256_source == result.sha256_readback == hashlib.sha256(image.read_bytes()).hexdigest()
    assert result.sha256_readback_sample == result.sha256_readback  # documented legacy alias
    assert result.manifest["verification_scope"] == "full_image_sha256"
    assert result.plan["readback_bytes"] == size
    assert card.read_bytes()[size:] == b"\xa5" * 8192
    assert sdcard_cmd._classify_write_result(result) == (
        "write_ok", "block_device_write_and_full_image_readback",
    )
    assert "Full-image readback matched" in sdcard_cmd._write_next_action("write_ok", result)


def test_full_readback_accepts_legal_short_reads():
    content = b"authored exact image extent"

    class ShortReader(io.BytesIO):
        def read(self, count):
            return super().read(min(count, 3))

    assert sdcard_writer._hash_written_image(ShortReader(content + b"ignored"), len(content), 7) == (
        hashlib.sha256(content).hexdigest()
    )


@pytest.mark.parametrize("fault", ["scope", "source_digest", "match", "missing_source", "invalid_digest"])
def test_partial_full_readback_metadata_never_upgrades_legacy_proof(fault):
    fields = {
        "success": True, "sha256_match": True, "verification_scope": "full_image_sha256",
        "sha256_readback": "a" * 64, "sha256_source": "a" * 64,
    }
    if fault == "scope":
        fields.pop("verification_scope")
    elif fault == "source_digest":
        fields["sha256_source"] = "b" * 64
    elif fault == "match":
        fields["sha256_match"] = False
    elif fault == "missing_source":
        fields.pop("sha256_source")
    else:
        fields["sha256_source"] = fields["sha256_readback"] = "invalid"
    assert not sdcard_writer.full_image_readback_verified(types.SimpleNamespace(**fields))


@pytest.mark.parametrize("advice_supported", [False, True])
def test_linux_cache_advice_occurs_after_sync_and_before_readback(
    file_backed_writer, monkeypatch, advice_supported,
):
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux cache advice is never issued on another host")
    size = 4096 + 512
    image, _card, device = file_backed_writer("linux", size)
    phases = []
    sync = os.fsync
    readback = sdcard_writer._hash_written_image

    def record_sync(descriptor):
        sync(descriptor)
        phases.append("synced")

    def record_advice(descriptor, offset, length, _advice):
        assert phases == ["synced"]
        assert (offset, length) == (0, size)
        phases.append("advised")
        if not advice_supported:
            raise OSError(errno.EINVAL, "authored advisory unavailability")

    def record_readback(*args):
        assert phases == ["synced", "advised"]
        phases.append("readback")
        return readback(*args)

    monkeypatch.setattr(sdcard_writer.os, "fsync", record_sync)
    monkeypatch.setattr(sdcard_writer.os, "posix_fadvise", record_advice, raising=False)
    monkeypatch.setattr(sdcard_writer.os, "POSIX_FADV_DONTNEED", 4, raising=False)
    monkeypatch.setattr(sdcard_writer, "_hash_written_image", record_readback)
    result = asyncio.run(write_sdcard(image, device, platform="linux"))
    assert result.success is True, result.errors
    assert phases == ["synced", "advised", "readback"]
    assert any("advisory only" in note for note in result.plan["io_notes"])


def test_source_read_error_reports_already_written_bytes(file_backed_writer, monkeypatch):
    image, _card, device = file_backed_writer("linux", 8192)
    original = sdcard_writer._open_source_image
    copy = sdcard_writer._stream_copy_blocking
    copying = False

    class FaultySource:
        def __init__(self, stream):
            self.stream = stream

        def __getattr__(self, name):
            return getattr(self.stream, name)

        def read(self, size):
            if copying and self.stream.tell() >= 4096:
                raise OSError(errno.EIO, "authored source read failure")
            return self.stream.read(size)

    def open_source(*args):
        stream, info = original(*args)
        return FaultySource(stream), info

    def copy_source(*args):
        nonlocal copying
        copying = True
        return copy(*args)

    monkeypatch.setattr(sdcard_writer, "_open_source_image", open_source)
    monkeypatch.setattr(sdcard_writer, "_stream_copy_blocking", copy_source)
    result = asyncio.run(write_sdcard(image, device, platform="linux", chunk_size_bytes=4096))
    assert result.success is False
    assert result.bytes_written == 4096
    assert any("source read failed" in error for error in result.errors)


def test_parse_physical_drive_number():
    fn = sdcard_writer._parse_physical_drive_number
    assert fn(r"\\.\PhysicalDrive2") == 2
    assert fn(r"\\.\physicaldrive10") == 10
    assert fn("/dev/sda") is None
    assert fn("nonsense") is None


# ----------------------------------------------------------------------
# write_sdcard() — safety gates
# ----------------------------------------------------------------------


def _make_image(tmp_path: Path, size: int = 8 * 1024 * 1024) -> Path:
    img = tmp_path / "test.img"
    # Use random-ish content so per-offset hashes change
    body = bytearray()
    for i in range(size // 16):
        body.extend((i & 0xFF).to_bytes(1, "little") * 16)
    if len(body) < size:
        body.extend(b"\x00" * (size - len(body)))
    img.write_bytes(bytes(body))
    return img


def test_write_refuses_missing_image(tmp_path):
    result = asyncio.run(write_sdcard(
        img_path=tmp_path / "nonexistent.img",
        device="/dev/null",
        verify=False, yes=True, platform="linux",
    ))
    assert result.success is False
    assert any("image file not found" in e.lower() for e in result.errors)


def test_write_refuses_empty_device(tmp_path):
    img = _make_image(tmp_path)
    result = asyncio.run(write_sdcard(
        img_path=img, device="   ",
        verify=False, yes=True, platform="linux",
    ))
    assert result.success is False
    assert any("device argument is empty" in e.lower() for e in result.errors)


@pytest.mark.parametrize("chunk_size", [0, -1, True, 1.5])
def test_invalid_chunk_size_refuses_before_source_or_device_io(tmp_path, monkeypatch, chunk_size):
    def no_io(*_):
        raise AssertionError("invalid chunk size must not open or probe any input")

    monkeypatch.setattr(sdcard_writer, "_open_source_image", no_io)
    monkeypatch.setattr(sdcard_writer, "probe_device", no_io)
    result = asyncio.run(write_sdcard(tmp_path / "source.img", "fixture", chunk_size_bytes=chunk_size))
    assert result.success is False
    assert result.bytes_written == 0
    assert result.errors == ["chunk_size_bytes must be a positive integer"]


def test_write_refuses_symlink_source_before_device_probe(tmp_path, monkeypatch):
    img = _make_image(tmp_path)
    link = tmp_path / "linked.img"
    try:
        link.symlink_to(img)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable: {exc}")

    monkeypatch.setattr(
        sdcard_writer,
        "probe_device",
        lambda *args, **kwargs: pytest.fail("source refusal must precede device probe"),
    )
    result = asyncio.run(
        write_sdcard(link, "/dev/sdz", verify=False, yes=True, platform="linux")
    )

    assert result.success is False
    assert result.bytes_written == 0
    assert any("must not be a symlink" in error for error in result.errors)


def test_write_refuses_multilink_source_before_device_probe(tmp_path, monkeypatch):
    img = _make_image(tmp_path)
    alias = tmp_path / "hardlink.img"
    try:
        os.link(img, alias)
    except OSError as exc:
        pytest.skip(f"hard-link creation unavailable: {exc}")

    monkeypatch.setattr(
        sdcard_writer,
        "probe_device",
        lambda *args, **kwargs: pytest.fail("source refusal must precede device probe"),
    )
    result = asyncio.run(
        write_sdcard(img, "/dev/sdz", verify=False, yes=True, platform="linux")
    )

    assert result.success is False
    assert result.bytes_written == 0
    assert any("hard links" in error for error in result.errors)


def test_write_refuses_source_identity_change_during_open(tmp_path, monkeypatch):
    img = _make_image(tmp_path)
    replacement = tmp_path / "replacement.img"
    replacement.write_bytes(b"R" * img.stat().st_size)
    real_os_open = os.open

    def swapped_open(path, flags, *args, **kwargs):
        if Path(path) == img:
            return real_os_open(replacement, flags, *args, **kwargs)
        return real_os_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(sdcard_writer.os, "open", swapped_open)
    monkeypatch.setattr(
        sdcard_writer,
        "probe_device",
        lambda *args, **kwargs: pytest.fail("source refusal must precede device probe"),
    )
    result = asyncio.run(
        write_sdcard(img, "/dev/sdz", verify=False, yes=True, platform="linux")
    )

    assert result.success is False
    assert result.bytes_written == 0
    assert any("identity changed while opening" in error for error in result.errors)


def test_write_dry_run_never_probes_or_opens_device(tmp_path, monkeypatch):
    img = _make_image(tmp_path)

    monkeypatch.setattr(
        sdcard_writer,
        "probe_device",
        lambda *args, **kwargs: pytest.fail("dry-run must not probe a device"),
    )
    monkeypatch.setattr(
        sdcard_writer,
        "_capture_destination_identity",
        lambda *args, **kwargs: pytest.fail("dry-run must not stat a device"),
    )
    result = asyncio.run(
        write_sdcard(
            img,
            "/dev/sdz",
            verify=True,
            yes=False,
            platform="linux",
            dry_run=True,
        )
    )

    assert result.success is True
    assert result.bytes_written == 0
    assert result.plan["device_probe_state"] == "not_attempted_dry_run"


def test_write_refuses_quarantined_analysis_artifact_before_device_probe(
    tmp_path, monkeypatch
):
    img = _make_image(tmp_path)
    Path(f"{img}.analysis.json").write_text(
        json.dumps(
            {
                "schema": "dcent.vnish_xil_analysis.v1",
                "write_authorized": False,
            }
        ),
        encoding="utf-8",
    )

    def forbidden_probe(*args, **kwargs):
        raise AssertionError("analysis refusal must precede device probing")

    monkeypatch.setattr(sdcard_writer, "probe_device", forbidden_probe)
    result = asyncio.run(
        write_sdcard(
            img_path=img,
            device="/dev/sdz",
            verify=False,
            yes=True,
            platform="linux",
        )
    )

    assert result.success is False
    assert result.bytes_written == 0
    assert any("quarantined local-analysis" in error for error in result.errors)


def test_write_refuses_oversized_device_without_yes(tmp_path, monkeypatch):
    img = _make_image(tmp_path)
    # Simulate a 1 TB device
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (1024 ** 4, False),
    )
    result = asyncio.run(write_sdcard(
        img_path=img, device="/dev/sda",
        verify=False, yes=False, platform="linux",
    ))
    assert result.success is False
    assert any("refusing without --yes" in e.lower() for e in result.errors)


def test_write_allows_oversized_device_with_yes(tmp_path, monkeypatch):
    img = _make_image(tmp_path)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (1024 ** 4, False),
    )
    # We still want to short-circuit before actually opening /dev/sda.
    # Use dry-run so we don't touch the device but pass the gate.
    result = asyncio.run(write_sdcard(
        img_path=img, device="/dev/sda",
        verify=False, yes=True, platform="linux", dry_run=True,
    ))
    assert result.success is True
    assert result.dry_run is True
    assert any("refusing without --yes" in e.lower() for e in result.errors) is False


def test_write_refuses_unknown_size_device_without_yes(tmp_path, monkeypatch):
    # probe_device returning (0, False) = size unknown (WMIC/PowerShell/
    # lseek failed). The oversized + fit gates are skipped on dev_size==0,
    # so unknown size must itself require --yes (2026-05-22 safety pin).
    img = _make_image(tmp_path)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (0, False),
    )
    result = asyncio.run(write_sdcard(
        img_path=img, device="/dev/sdX",
        verify=False, yes=False, platform="linux",
    ))
    assert result.success is False
    assert any("could not be probed" in e.lower() for e in result.errors)


def test_write_allows_unknown_size_with_yes(tmp_path, monkeypatch):
    img = _make_image(tmp_path)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (0, False),
    )
    # dry_run so we pass the gate without touching the device.
    result = asyncio.run(write_sdcard(
        img_path=img, device="/dev/sdX",
        verify=False, yes=True, platform="linux", dry_run=True,
    ))
    assert result.success is True
    assert any("could not be probed" in e.lower() for e in result.errors) is False


def test_write_unknown_size_dry_run_still_plans_without_yes(tmp_path, monkeypatch):
    # Dry-run never writes, so an unprobeable device should still produce
    # a plan (the unknown-size gate is exempt for dry-run).
    img = _make_image(tmp_path)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (0, False),
    )
    result = asyncio.run(write_sdcard(
        img_path=img, device="/dev/sdX",
        verify=False, yes=False, platform="linux", dry_run=True,
    ))
    assert result.success is True
    assert any("could not be probed" in e.lower() for e in result.errors) is False


def test_write_always_refuses_os_disk_even_with_yes(tmp_path, monkeypatch):
    img = _make_image(tmp_path)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (256 * 1024 ** 3, True),
    )
    result = asyncio.run(write_sdcard(
        img_path=img, device="/dev/sda",
        verify=False, yes=True, platform="linux",
    ))
    assert result.success is False
    assert any("os disk" in e.lower() for e in result.errors)


def test_write_refuses_undersized_device(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=64 * 1024 * 1024)  # 64 MiB
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (1 * 1024 * 1024, False),  # 1 MiB
    )
    result = asyncio.run(write_sdcard(
        img_path=img, device="/dev/sdz",
        verify=False, yes=True, platform="linux",
    ))
    assert result.success is False
    assert any("would not fit" in e.lower() for e in result.errors)


# ----------------------------------------------------------------------
# Happy path with mocked dd / mocked file IO
# ----------------------------------------------------------------------


class _FakeProc:
    def __init__(self, rc: int = 0, stdout: bytes = b"", stderr: bytes = b""):
        self.returncode = rc
        self._stdout = stdout
        self._stderr = stderr

    async def communicate(self):
        return self._stdout, self._stderr


def test_write_linux_happy_path(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=16 * 1024 * 1024)

    # Device is just a file we can read back for verification.
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (32 * 1024 * 1024))

    # Stub probe_device to return removable, sufficient size.
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (32 * 1024 * 1024, False),
    )

    # Fake dd: copy the image into our fake device file ourselves.
    async def fake_create_subprocess_exec(*cmd, **kwargs):
        # parse if=... of=...
        if_arg = next(a for a in cmd if isinstance(a, str) and a.startswith("if="))[3:]
        of_arg = next(a for a in cmd if isinstance(a, str) and a.startswith("of="))[3:]
        with open(if_arg, "rb") as src, open(of_arg, "rb+") as dst:
            dst.write(src.read())
        return _FakeProc(rc=0, stderr=b"16+0 records out\n")

    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", fake_create_subprocess_exec,
    )

    result = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=True, yes=True, platform="linux",
    ))
    assert result.success is True, f"errors: {result.errors}"
    assert result.bytes_written == img.stat().st_size
    assert result.sha256_match is True
    assert result.sha256_source is not None
    assert result.sha256_readback_sample is not None


def test_write_never_reopens_source_path_after_pinning(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=4 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (8 * 1024 * 1024))
    monkeypatch.setattr(
        sdcard_writer,
        "probe_device",
        lambda dev, plat: (8 * 1024 * 1024, False),
    )

    source_pinned = False
    real_open_source = sdcard_writer._open_source_image
    real_open = open

    def tracking_open_source(path):
        nonlocal source_pinned
        result = real_open_source(path)
        source_pinned = True
        return result

    def guarded_open(path, mode="r", *args, **kwargs):
        if source_pinned and Path(path) == img:
            raise AssertionError("source pathname reopened after it was pinned")
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(sdcard_writer, "_open_source_image", tracking_open_source)
    monkeypatch.setattr("builtins.open", guarded_open)
    result = asyncio.run(
        write_sdcard(img, str(dev_path), verify=True, yes=True, platform="linux")
    )

    assert result.success is True, result.errors
    assert dev_path.read_bytes()[: img.stat().st_size] == img.read_bytes()


def test_write_detects_same_inode_source_mutation_after_hash(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=4 * 1024 * 1024)
    original_sha = sdcard_writer._hash_image_file(img)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (8 * 1024 * 1024))
    monkeypatch.setattr(
        sdcard_writer,
        "probe_device",
        lambda dev, plat: (8 * 1024 * 1024, False),
    )

    real_write_unix = sdcard_writer._write_unix

    async def mutate_then_write(source, *args, **kwargs):
        with open(img, "r+b") as mutable:
            mutable.seek(0)
            mutable.write(b"MUTATED!")
            mutable.flush()
        return await real_write_unix(source, *args, **kwargs)

    monkeypatch.setattr(sdcard_writer, "_write_unix", mutate_then_write)
    result = asyncio.run(
        write_sdcard(
            img,
            str(dev_path),
            verify=False,
            yes=True,
            platform="linux",
            expected_sha256=original_sha,
        )
    )

    assert result.success is False
    assert result.bytes_written == img.stat().st_size
    assert any("source image changed" in error for error in result.errors)


def test_write_refuses_destination_path_swap_before_raw_open(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=4 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (8 * 1024 * 1024))
    replacement = tmp_path / "replacement.dev"
    replacement.write_bytes(b"\xA5" * (8 * 1024 * 1024))
    monkeypatch.setattr(
        sdcard_writer,
        "probe_device",
        lambda dev, plat: (8 * 1024 * 1024, False),
    )

    real_write_unix = sdcard_writer._write_unix

    async def swap_then_write(source, device, *args, **kwargs):
        os.replace(replacement, device)
        return await real_write_unix(source, device, *args, **kwargs)

    monkeypatch.setattr(sdcard_writer, "_write_unix", swap_then_write)
    result = asyncio.run(
        write_sdcard(img, str(dev_path), verify=False, yes=True, platform="linux")
    )

    assert result.success is False
    assert result.bytes_written == 0
    assert any("destination identity changed" in error for error in result.errors)
    assert dev_path.read_bytes()[:16] == b"\xA5" * 16


def test_write_rechecks_os_disk_status_immediately_before_open(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=4 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    original = b"\x7C" * (8 * 1024 * 1024)
    dev_path.write_bytes(original)
    probe_results = iter(
        [
            (8 * 1024 * 1024, False),
            (8 * 1024 * 1024, True),
        ]
    )
    monkeypatch.setattr(
        sdcard_writer,
        "probe_device",
        lambda dev, plat: next(probe_results),
    )

    result = asyncio.run(
        write_sdcard(img, str(dev_path), verify=False, yes=True, platform="linux")
    )

    assert result.success is False
    assert result.bytes_written == 0
    assert any("now identifies as the OS disk" in error for error in result.errors)
    assert dev_path.read_bytes() == original


def test_write_linux_verify_mismatch_flags_failure(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=16 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    # Pre-populate the device with garbage so readback differs.
    dev_path.write_bytes(b"\xFF" * (32 * 1024 * 1024))

    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (32 * 1024 * 1024, False),
    )

    real_readback = sdcard_writer._hash_written_image

    def mismatching_device_readback(handle, image_size, chunk_size):
        if isinstance(handle.name, str) and Path(handle.name) == dev_path:
            return "ff" * 32
        return real_readback(handle, image_size, chunk_size)

    monkeypatch.setattr(
        sdcard_writer,
        "_hash_written_image",
        mismatching_device_readback,
    )

    result = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=True, yes=True, platform="linux",
    ))
    assert result.success is False
    assert result.sha256_match is False
    assert any("mismatch" in e.lower() for e in result.errors)


def test_write_linux_partial_copy_reports_measured_count(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=4 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (8 * 1024 * 1024))

    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (8 * 1024 * 1024, False),
    )

    def failing_copy(*args, **kwargs):
        raise sdcard_writer._RawCopyError("simulated destination error", 1234)

    monkeypatch.setattr(sdcard_writer, "_stream_copy_blocking", failing_copy)

    result = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=False, yes=True, platform="linux",
    ))
    assert result.success is False
    assert result.bytes_written == 1234
    assert any("raw write failed" in e.lower() for e in result.errors)


def test_write_dry_run_emits_plan(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=8 * 1024 * 1024)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (16 * 1024 * 1024, False),
    )
    result = asyncio.run(write_sdcard(
        img_path=img, device="/dev/sdz",
        verify=True, yes=True, platform="linux", dry_run=True,
    ))
    assert result.success is True
    assert result.dry_run is True
    assert result.bytes_written == 0  # nothing actually written
    assert result.plan is not None
    assert result.plan["platform"] == "linux"
    assert result.plan["image_size_bytes"] == img.stat().st_size
    assert result.plan["chunk_size_bytes"] == DEFAULT_CHUNK_SIZE_BYTES


# ----------------------------------------------------------------------
# Windows path (mocked diskpart + file IO)
# ----------------------------------------------------------------------


def test_write_windows_happy_path(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=12 * 1024 * 1024)
    dev_path = tmp_path / "physicaldrive.bin"
    dev_path.write_bytes(b"\x00" * (24 * 1024 * 1024))

    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (24 * 1024 * 1024, False),
    )

    # diskpart is called for offline + online; pretend both succeeded.
    monkeypatch.setattr(
        sdcard_writer, "_windows_disk_offline",
        lambda disk, offline: (True, f"diskpart fake offline={offline}"),
    )
    monkeypatch.setattr(
        sdcard_writer, "_windows_dismount_volumes",
        lambda disk: ["no volumes mounted"],
    )

    # The Windows write path expects the device string to parse as a
    # PhysicalDriveN. Build a device string that does, and have the
    # writer redirect IO to our temp file via a custom open.
    fake_device = r"\\.\PhysicalDrive9"

    real_open = open

    def fake_open(path, mode="r", *args, **kwargs):
        if path == fake_device:
            return real_open(str(dev_path), mode, *args, **kwargs)
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", fake_open)

    result = asyncio.run(write_sdcard(
        img_path=img, device=fake_device,
        verify=True, yes=True, platform="windows",
    ))
    assert result.success is True, f"errors: {result.errors}"
    assert result.bytes_written == img.stat().st_size
    assert result.sha256_match is True


def test_write_windows_rejects_unparseable_device(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=2 * 1024 * 1024)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (16 * 1024 * 1024, False),
    )
    result = asyncio.run(write_sdcard(
        img_path=img, device="C:",
        verify=False, yes=True, platform="windows",
    ))
    assert result.success is False
    assert any("could not parse" in e.lower() or "physicaldriven" in e.lower() for e in result.errors)


# ----------------------------------------------------------------------
# Manifest
# ----------------------------------------------------------------------


def test_manifest_serialises_to_json(tmp_path):
    result = WriteResult(
        success=True,
        bytes_written=12345,
        sha256_match=True,
        duration_s=1.234,
        platform="linux",
        device="/dev/sdx",
        image_path=str(tmp_path / "x.img"),
        sha256_source="aa" * 32,
        sha256_readback_sample="bb" * 32,
        errors=[],
    )
    manifest_path = tmp_path / "x.img.write.json"
    sdcard_writer.emit_manifest(result, manifest_path)
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert data["device"] == "/dev/sdx"
    assert data["bytes_written"] == 12345
    assert data["sha256_source"] == "aa" * 32
    assert data["success"] is True


# ----------------------------------------------------------------------
# CLI envelope (table mode is non-deterministic — exercise JSON path)
# ----------------------------------------------------------------------


def test_run_write_dry_run_json(tmp_path, monkeypatch, capsys):
    img = _make_image(tmp_path, size=4 * 1024 * 1024)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (16 * 1024 * 1024, False),
    )
    args = argparse.Namespace(
        sdcard_action="write",
        img_path=str(img),
        device="/dev/sdz",
        verify=False,
        write_yes=True,
        platform="linux",
        chunk_size=4,
        dry_run=True,
        manifest=None,
        output_format="json",
    )
    sdcard_cmd.run_write(args)
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["result"]["success"] is True
    assert data["result"]["write_state"] == "dry_run_ok"
    assert data["result"]["proof_scope"] == "local_plan_only"
    assert "raw removable SD device" in data["result"]["next_action"]
    assert data["plan"]["platform"] == "linux"


@pytest.mark.parametrize(("size", "yes", "state", "code"), [
    (1024, False, "eligible", 0),
    (1, True, "image_does_not_fit", 2),
    (OVERSIZED_DEVICE_BYTES + 1, False, "oversized", 2),
    (OVERSIZED_DEVICE_BYTES + 1, True, "eligible", 0),
])
def test_checked_preview_reports_card_capacity_without_opening_device(tmp_path, monkeypatch, capsys, size, yes, state, code):
    img = _make_image(tmp_path, size=8)
    card = SdcardDevice("/dev/sdz", size, "USB", "Fixture Reader")
    monkeypatch.setattr(sdcard_writer, "inspect_sdcard_device", lambda *args: card)
    for name in ("probe_device", "_capture_destination_identity", "_open_destination", "_write_windows", "_write_unix"):
        monkeypatch.setattr(sdcard_writer, name, lambda *args, **kwargs: pytest.fail("Preview accessed raw device"))
    arguments = ["sdcard", "write", str(img), "--device", card.device, "--dry-run", "--check-device"]
    args = _build_full_parser().parse_args([*arguments, *(["--yes"] if yes else [])])
    args.output_format = "json"
    assert args.func(args) == code
    payload = json.loads(capsys.readouterr().out)
    assert payload["result"]["proof_scope"] == "local_plan_and_host_disk_metadata"
    assert payload["result"]["bytes_written"] == 0
    assert payload["result"]["destination_check"]["state"] == state
    assert payload["manifest"]["destination_check"]["observed"]["model"] == card.model
    assert payload["plan"]["device_size_bytes"] == size
    assert payload["plan"]["device_probe_state"] == "host_disk_metadata"


def test_checked_preview_rejects_hash_before_reading_inventory(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=8)
    monkeypatch.setattr(sdcard_writer, "inspect_sdcard_device", lambda *args: pytest.fail("Untrusted image reached inventory"))
    result = asyncio.run(write_sdcard(img, "/dev/sdz", dry_run=True, check_device=True, expected_sha256="0" * 64))
    assert not result.success and result.destination_check is None
    assert "signature/hash verification failed" in result.errors[0]


@pytest.mark.parametrize(("fault", "state", "scope"), [
    (DeviceSelectionError("startup_disk", "Startup disk reported"), "os_disk_refused", "local_plan_and_host_disk_metadata"),
    (DeviceSelectionError("not_writable_candidate", "Card unplugged"), "device_check_refused", "local_plan_and_host_disk_metadata"),
    (DeviceDiscoveryError("Storage inventory unavailable"), "device_check_refused", "local_plan_only"),
])
def test_checked_preview_refuses_uncertain_device_even_with_yes(tmp_path, monkeypatch, capsys, fault, state, scope):
    img = _make_image(tmp_path, size=8)

    def fail(*args):
        raise fault

    monkeypatch.setattr(sdcard_writer, "inspect_sdcard_device", fail)
    args = _build_full_parser().parse_args(
        ["sdcard", "write", str(img), "--device", "/dev/sdz", "--dry-run", "--check-device", "--yes"],
    )
    args.output_format = "json"
    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["result"]["write_state"] == state
    assert payload["result"]["proof_scope"] == scope
    assert payload["result"]["bytes_written"] == 0


@pytest.mark.parametrize(("platform", "device"), [("windows", r"\\.\PhysicalDrive9"), ("macos", "/dev/rdisk9")])
def test_checked_writer_refuses_changed_card_before_dismount(tmp_path, monkeypatch, platform, device):
    img = _make_image(tmp_path, size=8)
    cards = iter([SdcardDevice(device, 4096, "USB", "first"), SdcardDevice(device, 4096, "USB", "second")])
    monkeypatch.setattr(sdcard_writer, "inspect_sdcard_device", lambda *args: next(cards))
    monkeypatch.setattr(sdcard_writer, "_windows_dismount_volumes", lambda *args: pytest.fail("Dismounted changed device"))
    monkeypatch.setattr(sdcard_writer.subprocess, "run", lambda *args, **kwargs: pytest.fail("Unmounted changed device"))
    monkeypatch.setattr(sdcard_writer, "_open_destination", lambda *args: pytest.fail("Opened changed device"))
    result = asyncio.run(write_sdcard(img, device, platform=platform, check_device=True))
    assert not result.success and result.bytes_written == 0
    assert result.destination_check["state"] == "destination_changed"


def test_checked_write_keeps_full_readback_through_existing_writer(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=512)
    spare = tmp_path / "simulated-card"
    spare.write_bytes(b"\0" * 2048)
    card = SdcardDevice(str(spare), spare.stat().st_size, "USB", "Fixture Reader")
    observations = []

    def inspect(device, platform):
        observations.append((device, platform))
        return card

    monkeypatch.setattr(sdcard_writer, "inspect_sdcard_device", inspect)
    monkeypatch.setattr(sdcard_writer, "probe_device", lambda *args: pytest.fail("Used the legacy probe"))
    result = asyncio.run(write_sdcard(img, card.device, check_device=True, platform="linux"))
    assert observations == [(card.device, "linux")] * 2
    assert sdcard_writer.full_image_readback_verified(result)
    assert spare.read_bytes() == img.read_bytes() + b"\0" * 1536
    assert result.manifest["destination_check"]["state"] == "eligible"


def test_run_write_missing_image_json(tmp_path, capsys):
    args = argparse.Namespace(
        sdcard_action="write",
        img_path=str(tmp_path / "nope.img"),
        device="/dev/null",
        verify=False,
        write_yes=True,
        platform="linux",
        chunk_size=4,
        dry_run=False,
        manifest=None,
        output_format="json",
    )
    sdcard_cmd.run_write(args)
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["result"]["success"] is False
    assert data["result"]["write_state"] == "image_not_found"
    assert "Build or locate the .img" in data["result"]["next_action"]


def test_run_write_emits_manifest_alongside_image(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=4 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (8 * 1024 * 1024))
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (8 * 1024 * 1024, False),
    )

    async def fake_dd(*cmd, **kwargs):
        if_arg = next(a for a in cmd if a.startswith("if="))[3:]
        of_arg = next(a for a in cmd if a.startswith("of="))[3:]
        with open(if_arg, "rb") as s, open(of_arg, "rb+") as d:
            d.write(s.read())
        return _FakeProc(rc=0)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_dd)

    args = argparse.Namespace(
        sdcard_action="write",
        img_path=str(img),
        device=str(dev_path),
        verify=True,
        write_yes=True,
        platform="linux",
        chunk_size=4,
        dry_run=False,
        manifest=None,
        output_format="json",
    )
    sdcard_cmd.run_write(args)
    manifest_path = img.with_suffix(img.suffix + ".write.json")
    assert manifest_path.exists()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert data["success"] is True
    assert data["bytes_written"] == img.stat().st_size


# ----------------------------------------------------------------------
# CE-159 — pre-write signature/hash verification (fail-closed, additive)
# ----------------------------------------------------------------------


async def _fake_dd_copy(*cmd, **kwargs):
    """Fake `dd`/`create_subprocess_exec` that copies if=... into of=..."""
    if_arg = next(a for a in cmd if isinstance(a, str) and a.startswith("if="))[3:]
    of_arg = next(a for a in cmd if isinstance(a, str) and a.startswith("of="))[3:]
    with open(if_arg, "rb") as src, open(of_arg, "rb+") as dst:
        dst.write(src.read())
    return _FakeProc(rc=0)


def _explode_dd_factory(reason: str):
    async def _explode(*cmd, **kwargs):
        raise AssertionError(reason)
    return _explode


def test_write_refuses_on_expected_sha256_mismatch(tmp_path, monkeypatch):
    # A trusted --expected-sha256 that does NOT match the image must
    # refuse BEFORE any block device is touched: dd is never invoked.
    img = _make_image(tmp_path, size=16 * 1024 * 1024)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (32 * 1024 * 1024, False),
    )
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec",
        _explode_dd_factory("dd must NOT run when the pre-write hash gate refuses"),
    )

    result = asyncio.run(write_sdcard(
        img_path=img, device="/dev/sdz",
        verify=False, yes=True, platform="linux",
        expected_sha256="00" * 32,
    ))
    assert result.success is False
    assert result.bytes_written == 0
    assert any("verification failed" in e.lower() for e in result.errors)


def test_write_proceeds_on_expected_sha256_match(tmp_path, monkeypatch):
    # The real image hash (passed uppercased to prove case-insensitive
    # normalization) satisfies the gate; the write proceeds end-to-end.
    img = _make_image(tmp_path, size=16 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (32 * 1024 * 1024))
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (32 * 1024 * 1024, False),
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_dd_copy)

    expected = sdcard_writer._hash_image_file(img)
    result = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=True, yes=True, platform="linux",
        expected_sha256=expected.upper(),
    ))
    assert result.success is True, f"errors: {result.errors}"
    assert result.bytes_written == img.stat().st_size
    assert not any("verification failed" in e.lower() for e in result.errors)


def test_write_sidecar_hash_autodetected(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=16 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (32 * 1024 * 1024))
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (32 * 1024 * 1024, False),
    )
    sidecar = img.with_name(img.name + ".sha256")

    # WRONG hash in the sidecar → autodetected gate refuses; dd never runs.
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec",
        _explode_dd_factory("dd must NOT run when the sidecar hash mismatches"),
    )
    sidecar.write_text("11" * 32 + "\n", encoding="utf-8")
    refused = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=False, yes=True, platform="linux",
    ))
    assert refused.success is False
    assert refused.bytes_written == 0
    assert any("verification failed" in e.lower() for e in refused.errors)

    # RIGHT hash, sha256sum format ("<hex>  <name>") → gate passes, write runs.
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_dd_copy)
    real = sdcard_writer._hash_image_file(img)
    sidecar.write_text(f"{real}  {img.name}\n", encoding="utf-8")
    ok = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=True, yes=True, platform="linux",
    ))
    assert ok.success is True, f"errors: {ok.errors}"
    assert not any("verification failed" in e.lower() for e in ok.errors)


def test_write_present_but_unparseable_sidecar_refuses(tmp_path, monkeypatch):
    # A present-but-unparseable sidecar (no valid 64-hex token) is a HARD
    # refusal — a broken pin must not silently write.
    img = _make_image(tmp_path, size=16 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (32 * 1024 * 1024))
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (32 * 1024 * 1024, False),
    )
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec",
        _explode_dd_factory("dd must NOT run when the sidecar is unparseable"),
    )
    img.with_name(img.name + ".sha256").write_text("not-a-hash\n", encoding="utf-8")
    result = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=False, yes=True, platform="linux",
    ))
    assert result.success is False
    assert result.bytes_written == 0
    assert any("verification failed" in e.lower() for e in result.errors)


def test_write_no_reference_is_unchanged(tmp_path, monkeypatch):
    # No --expected-sha256 and no sidecar → the gate is inert; the write
    # proceeds exactly as before CE-159.
    img = _make_image(tmp_path, size=16 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (32 * 1024 * 1024))
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (32 * 1024 * 1024, False),
    )
    assert not img.with_name(img.name + ".sha256").exists()
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_dd_copy)

    result = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=True, yes=True, platform="linux",
    ))
    assert result.success is True, f"errors: {result.errors}"
    assert result.bytes_written == img.stat().st_size
    assert not any("verification failed" in e.lower() for e in result.errors)


def test_discover_expected_sha256_helper(tmp_path):
    fn = sdcard_writer._discover_expected_sha256
    img = tmp_path / "x.img"
    img.write_bytes(b"\x00" * 16)
    sidecar = img.with_name(img.name + ".sha256")

    # Absent sidecar → None (byte-identical old behavior).
    assert fn(img) is None

    # Bare 64-hex line (with trailing junk whitespace) → parsed, lowered.
    sidecar.write_text("  " + ("AB" * 32) + "  \n", encoding="utf-8")
    hex_val, src = fn(img)
    assert hex_val == "ab" * 32
    assert "sidecar" in src and "unparseable" not in src

    # sha256sum format "<hex>  <name>" → leading token parsed.
    sidecar.write_text(f"{'cd' * 32}  x.img\n", encoding="utf-8")
    hex_val2, _ = fn(img)
    assert hex_val2 == "cd" * 32

    # Present but unparseable → empty-hash sentinel with unparseable label.
    sidecar.write_text("garbage not a hash\n", encoding="utf-8")
    hex_val3, src3 = fn(img)
    assert hex_val3 == ""
    assert "unparseable" in src3


def test_run_write_signature_mismatch_json(tmp_path, monkeypatch, capsys):
    # CLI envelope surfaces the signature_mismatch state via --expected-sha256.
    img = _make_image(tmp_path, size=4 * 1024 * 1024)
    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (16 * 1024 * 1024, False),
    )
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec",
        _explode_dd_factory("dd must NOT run behind the CLI signature gate"),
    )
    args = argparse.Namespace(
        sdcard_action="write",
        img_path=str(img),
        device="/dev/sdz",
        verify=False,
        write_yes=True,
        platform="linux",
        chunk_size=4,
        dry_run=False,
        manifest=None,
        expected_sha256="00" * 32,
        output_format="json",
    )
    sdcard_cmd.run_write(args)
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["result"]["success"] is False
    assert data["result"]["write_state"] == "signature_mismatch"
    assert data["result"]["proof_scope"] == "local_artifact_unreadable"
    assert data["result"]["bytes_written"] == 0


def test_write_help_shows_expected_sha256(capsys):
    parser = _build_full_parser()
    with pytest.raises(SystemExit) as excinfo:
        parser.parse_args(["sdcard", "write", "--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    assert "--expected-sha256" in out
