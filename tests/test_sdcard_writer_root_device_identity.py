# SPDX-License-Identifier: GPL-3.0-only
"""Disk-name parsing and writer handoff controls; no real devices or commands."""
from __future__ import annotations

import asyncio
import builtins
import hashlib
import io
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import sdcard_writer as writer


@pytest.mark.parametrize("selected,root,expected", [
    ("/dev/mmcblk1", "/dev/mmcblk0p2", False),
    ("/dev/mmcblk12", "/dev/mmcblk2p3", False),
    ("/dev/mmcblk12", "/dev/mmcblk12p3", True),
    ("/dev/mmcblk12p1", "/dev/mmcblk12p3", True),
    ("/dev/mmcblk1", "/dev/mmcblk10p2", False),
    ("/dev/nvme0n1", "/dev/nvme0n10p2", False),
    ("/dev/nvme1n1", "/dev/nvme0n1p2", False),
    ("/dev/nvme0n12", "/dev/nvme0n12p3", True),
    ("/dev/nvme0n12p1", "/dev/nvme0n12p7", True),
    ("/dev/sda", "/dev/sdab1", False),
    ("/dev/sdab", "/dev/sdab10", True),
    ("/dev/sda2", "/dev/sda1", True),
    ("/dev/vda", "/dev/vdb1", False),
    ("/dev/vdz", "/dev/vdz12", True),
    ("/dev/xvda", "/dev/xvdaa1", False),
    ("/dev/xvdaa2", "/dev/xvdaa1", True),
    ("/dev/rdisk2", "/dev/disk0s2", False),
    ("/dev/rdisk12", "/dev/disk12s1s1", True),
    ("/dev/disk2s1", "/dev/disk2s2", True),
    ("/dev/root", "/dev/root", True),
])
def test_exact_disk_and_partition_boundaries(monkeypatch, selected, root, expected):
    monkeypatch.setattr(writer.os.path, "realpath", lambda path, *a, **k: str(path))
    assert writer._unix_device_is_root(selected, root) is expected


@pytest.mark.parametrize("selected,root,aliases,expected", [
    ("/dev/disk/by-id/removable", "/dev/mmcblk0p2",
     {"/dev/disk/by-id/removable": "/dev/mmcblk2"}, False),
    ("/dev/disk/by-id/system", "/dev/mmcblk0p2",
     {"/dev/disk/by-id/system": "/dev/mmcblk0"}, True),
    ("/dev/mmcblk0", "/dev/root", {"/dev/root": "/dev/mmcblk0p2"}, True),
    ("/dev/disk/by-id/system-part1", "/dev/nvme0n1p2",
     {"/dev/disk/by-id/system-part1": "/dev/nvme0n1p1"}, True),
])
def test_canonical_aliases_keep_system_partition_protection(
    monkeypatch, selected, root, aliases, expected,
):
    monkeypatch.setattr(writer.os.path, "realpath", lambda path, *a, **k: aliases.get(str(path), str(path)))
    assert writer._unix_device_is_root(selected, root) is expected


@pytest.mark.parametrize("selected,root", [
    ("/dev/md0", "/dev/md1p1"),
    ("/dev/loop0", "/dev/loop1p1"),
    ("/dev/custom1", "/dev/custom2"),
    ("/dev/123", "/dev/custom"),
])
def test_unknown_families_retain_conservative_legacy_fallback(monkeypatch, selected, root):
    monkeypatch.setattr(writer.os.path, "realpath", lambda path, *a, **k: str(path))
    assert writer._unix_device_is_root(selected, root) is True


def _probe_inputs(monkeypatch, selected, root, authored_device):
    real_open = builtins.open
    opened = []

    def local_open(path, mode="r", *args, **kwargs):
        path = str(path)
        if path == selected:
            assert mode == "rb"
            opened.append(path)
            return real_open(authored_device, mode, *args, **kwargs)
        if path == "/proc/mounts":
            opened.append(path)
            return io.StringIO(f"{root} / ext4 rw 0 0\n")
        if path.startswith(("/dev/", "/proc/")):
            raise AssertionError(f"Unexpected external path: {path}")
        return real_open(path, mode, *args, **kwargs)

    def no_command(*args, **kwargs):
        raise AssertionError("No command or device probe is authorized by these controls")

    monkeypatch.setattr(builtins, "open", local_open)
    monkeypatch.setattr(writer.os.path, "realpath", lambda path, *a, **k: str(path))
    monkeypatch.setattr(writer.subprocess, "run", no_command)
    return opened


@pytest.mark.parametrize("selected,root,expected", [
    ("/dev/mmcblk1", "/dev/mmcblk0p2", False),
    ("/dev/mmcblk0", "/dev/mmcblk0p2", True),
    ("/dev/mmcblk0p3", "/dev/mmcblk0p2", True),
    ("/dev/sda", "/dev/sdab1", False),
    ("/dev/nvme0n12", "/dev/nvme0n12p1", True),
])
def test_mount_probe_uses_exact_identity(monkeypatch, tmp_path, selected, root, expected):
    authored = tmp_path / "authored-device.data"
    authored.write_bytes(b"authored ordinary storage" * 200)
    size = authored.stat().st_size
    opened = _probe_inputs(monkeypatch, selected, root, authored)
    assert writer._probe_device_unix(selected) == (size, expected)
    assert opened == [selected, "/proc/mounts"]


@pytest.mark.parametrize("selected,root,expected", [
    ("/dev/rdisk2", "/dev/disk0s2", False),
    ("/dev/rdisk12", "/dev/disk12s1s1", True),
    ("/dev/disk2s1", "/dev/disk2s2", True),
])
def test_df_fallback_matches_raw_and_buffered_nodes(monkeypatch, tmp_path, selected, root, expected):
    authored = tmp_path / "authored-device.data"
    authored.write_bytes(b"local fixture")
    real_open = builtins.open
    commands = []

    def local_open(path, mode="r", *args, **kwargs):
        if str(path) == selected:
            assert mode == "rb"
            return real_open(authored, mode, *args, **kwargs)
        assert str(path) == "/proc/mounts"
        raise FileNotFoundError("authored non-Linux fixture")

    def local_df(argv, **kwargs):
        commands.append((argv, kwargs))
        return SimpleNamespace(returncode=0, stdout=f"Filesystem 512-blocks Used Available Capacity Mounted on\n{root} 10 1 9 10% /\n")

    monkeypatch.setattr(builtins, "open", local_open)
    monkeypatch.setattr(writer.os.path, "realpath", lambda path, *a, **k: str(path))
    monkeypatch.setattr(writer.subprocess, "run", local_df)
    assert writer._probe_device_unix(selected) == (len(b"local fixture"), expected)
    assert commands == [(["df", "/"], dict(check=False, capture_output=True, text=True, timeout=5))]


@pytest.mark.parametrize("selected,allowed", [("/dev/mmcblk1", True), ("/dev/mmcblk0p3", False)])
def test_writer_handoff_only_uses_authored_ordinary_files(monkeypatch, tmp_path, selected, allowed):
    image = tmp_path / "authored.img"
    payload = b"authored-not-firmware\n" * 200
    image.write_bytes(payload)
    device = tmp_path / "authored-device.data"
    original = b"X" * (len(payload) * 2)
    device.write_bytes(original)
    opened = _probe_inputs(monkeypatch, selected, "/dev/mmcblk0p2", device)
    real_open = builtins.open
    destinations = []

    def local_destination(name, expected_identity):
        assert name == selected and expected_identity is None
        destinations.append(name)
        return real_open(device, "r+b", buffering=0)

    monkeypatch.setattr(writer, "_capture_destination_identity", lambda name: None)
    monkeypatch.setattr(writer, "_open_destination", local_destination)
    result = asyncio.run(writer.write_sdcard(
        image, selected, verify=False, yes=True, platform="linux",
        expected_sha256=hashlib.sha256(payload).hexdigest(),
    ))
    assert result.success is allowed
    if allowed:
        assert result.bytes_written == len(payload)
        assert device.read_bytes() == payload + original[len(payload):]
        assert destinations == [selected]
        assert opened == [selected, "/proc/mounts", selected, "/proc/mounts"]
    else:
        assert result.bytes_written == 0 and device.read_bytes() == original and destinations == []
        assert any("OS disk" in error for error in result.errors)
        assert opened == [selected, "/proc/mounts"]
