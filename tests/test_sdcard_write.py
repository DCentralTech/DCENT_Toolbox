"""Tests for `dcent sdcard write` — cross-platform raw SD-image writer.

All paths are mocked. We never actually open a real block device in
tests. The strategy:

* The Linux/macOS path is exercised by monkey-patching
  ``asyncio.create_subprocess_exec`` so `dd` is faked.
* The Windows path is exercised by monkey-patching the diskpart
  invocation and the binary file open. We test the safety gates on
  every platform by stubbing ``probe_device``.
* The hashing helpers are unit-tested directly.

Pre-existing W10-era ``test_install.py`` / ``test_cli.py`` failures
are unrelated to this module.
"""

from __future__ import annotations

import argparse
import asyncio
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


def test_write_linux_verify_mismatch_flags_failure(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=16 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    # Pre-populate the device with garbage so readback differs.
    dev_path.write_bytes(b"\xFF" * (32 * 1024 * 1024))

    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (32 * 1024 * 1024, False),
    )

    async def fake_dd_that_does_nothing(*cmd, **kwargs):
        # claim success but don't actually copy
        return _FakeProc(rc=0, stderr=b"")

    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", fake_dd_that_does_nothing,
    )

    result = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=True, yes=True, platform="linux",
    ))
    assert result.success is False
    assert result.sha256_match is False
    assert any("mismatch" in e.lower() for e in result.errors)


def test_write_linux_dd_nonzero_rc_raises(tmp_path, monkeypatch):
    img = _make_image(tmp_path, size=4 * 1024 * 1024)
    dev_path = tmp_path / "fake.dev"
    dev_path.write_bytes(b"\x00" * (8 * 1024 * 1024))

    monkeypatch.setattr(
        sdcard_writer, "probe_device",
        lambda dev, plat: (8 * 1024 * 1024, False),
    )

    async def failing_dd(*cmd, **kwargs):
        return _FakeProc(rc=1, stderr=b"dd: write error")

    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", failing_dd,
    )

    result = asyncio.run(write_sdcard(
        img_path=img, device=str(dev_path),
        verify=False, yes=True, platform="linux",
    ))
    assert result.success is False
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
