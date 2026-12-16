"""Disk inventory and insertion-window tests without opening any disk nodes."""

import argparse
import asyncio
import json
import plistlib
import subprocess
from unittest.mock import Mock
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli.commands import sdcard
from dcent_toolbox.core import sdcard_devices
from dcent_toolbox.core.sdcard_devices import SdcardDevice


def test_linux_walks_mount_ancestry_and_keeps_only_whole_writable_media(monkeypatch, tmp_path):
    def disk(path, **fields):
        return {"path": path, "type": "disk", "rm": False, "ro": False,
                "tran": "usb", "size": 32_000_000_000, **fields}

    fixtures = {"blockdevices": [
        disk("/dev/sda", children=[{"mountpoints": [None], "children": [{"mountpoints": ["/"]}]}]),
        disk("/dev/sdb", model="USB Reader", children=[{"mountpoints": ["/media/card"]}]),
        disk("/dev/mmcblk1", rm=True, tran=None),
        disk("/dev/sdb1", rm=True, type="part"),
        disk("/dev/sdc", ro=True),
        disk("/dev/sdd", size=0),
        disk("/dev/nvme0n1", tran="nvme"),
        disk("/dev/loop0", rm=True, type="loop"),
    ]}

    def run(args, *, check, capture_output, timeout):
        assert args[:5] == ("lsblk", "--bytes", "--json", "--paths", "--tree")
        assert check and capture_output and 0 < timeout <= 15
        return SimpleNamespace(stdout=json.dumps(fixtures).encode())

    monkeypatch.setattr(sdcard_devices.subprocess, "run", run)
    assert sdcard_devices.discover_sdcard_devices("linux") == [
        SdcardDevice("/dev/mmcblk1", 32_000_000_000, "removable", ""),
        SdcardDevice("/dev/sdb", 32_000_000_000, "USB", "USB Reader"),
    ]
    with pytest.raises(sdcard_devices.DeviceSelectionError, match="startup or system disk"):
        sdcard_devices.inspect_sdcard_device("/dev/sda", "linux")
    with pytest.raises(sdcard_devices.DeviceSelectionError, match="whole writable"):
        sdcard_devices.inspect_sdcard_device("/dev/sdb1", "linux")
    assert sdcard_devices.inspect_sdcard_device("/dev/sdc", "linux", read_only=True).transport == "USB"
    with pytest.raises(sdcard_devices.DeviceSelectionError, match="startup or system disk"):
        sdcard_devices.inspect_sdcard_device("/dev/sda", "linux", read_only=True)
    with pytest.raises(sdcard_devices.DeviceSelectionError, match="whole SD or USB"):
        sdcard_devices.inspect_sdcard_device("/dev/sdb1", "linux", read_only=True)


    from dcent_toolbox.core import sdcard_writer

    image = tmp_path / "fixture.img"
    image.write_bytes(b"ordinary fixture")
    destination = Mock(side_effect=AssertionError("startup disk opened"))
    monkeypatch.setattr(sdcard_writer, "_open_destination", destination)
    for preview in (True, False):
        result = asyncio.run(sdcard_writer.write_sdcard(
            image, "/dev/sda", platform="linux", check_device=True, dry_run=preview, yes=True,
            expected_device=SdcardDevice("/dev/sda", 32_000_000_000, "USB", ""),
        ))
        assert not result.success and result.bytes_written == 0
        assert result.destination_check["state"] == "startup_disk"
        destination.assert_not_called()


def test_windows_inventory_filters_system_offline_and_read_only_disks(monkeypatch):
    def disk(number, **fields):
        return {"Number": number, "Size": 32_000_000_000, "Bus": "7", "IsBoot": False,
                "IsSystem": False, "BootFromDisk": None, "IsOffline": False, "IsReadOnly": False,
                "FriendlyName": "Lecteur SD é", **fields}

    fixtures = [disk(0, IsBoot=True), disk(1, IsSystem=True), disk(2, BootFromDisk=True),
                disk(3), disk(4, Bus="SD"), disk(5, IsOffline=True), disk(6, IsReadOnly=True),
                disk(7, Size=0), disk(8, Bus="NVMe"), disk(9, IsBoot=None)]

    def run(args, **kwargs):
        assert args[:4] == ("powershell", "-NoProfile", "-NonInteractive", "-Command")
        assert "Get-Disk" in args[4] and "ConvertTo-Json" in args[4]
        return SimpleNamespace(stdout=json.dumps(fixtures, ensure_ascii=False).encode())

    monkeypatch.setattr(sdcard_devices.subprocess, "run", run)
    assert sdcard_devices.discover_sdcard_devices("windows") == [
        SdcardDevice(r"\\.\PhysicalDrive3", 32_000_000_000, "USB", "Lecteur SD é"),
        SdcardDevice(r"\\.\PhysicalDrive4", 32_000_000_000, "SD", "Lecteur SD é"),
    ]
    assert sdcard_devices.inspect_sdcard_device(r"\\.\physicaldrive3", "windows").transport == "USB"
    with pytest.raises(sdcard_devices.DeviceSelectionError, match="startup or system disk"):
        sdcard_devices.inspect_sdcard_device(r"\\.\PhysicalDrive2", "windows")
    assert sdcard_devices.inspect_sdcard_device(r"\\.\PhysicalDrive6", "windows", read_only=True).transport == "USB"
    with pytest.raises(sdcard_devices.DeviceSelectionError, match="whole SD or USB"):
        sdcard_devices.inspect_sdcard_device(r"\\.\PhysicalDrive5", "windows", read_only=True)


def test_macos_excludes_startup_physical_store_and_reports_raw_whole_device(monkeypatch):
    def physical(identifier, **fields):
        return {"DeviceIdentifier": identifier, "WholeDisk": True, "WritableMedia": True,
                "TotalSize": 32_000_000_000, "Internal": False, "BusProtocol": "USB", **fields}

    replies = {
        ("list", "-plist", "physical"): {"WholeDisks": ["disk0", "disk2", "disk4", "disk5"]},
        ("info", "-plist", "/"): {"ParentWholeDisk": "disk1", "APFSContainerReference": "disk1"},
        ("info", "-plist", "disk1"): {"APFSPhysicalStores": [{"APFSPhysicalStore": "disk0s2"}]},
        ("info", "-plist", "disk0s2"): {"ParentWholeDisk": "disk0"},
        ("info", "-plist", "disk2"): physical("disk2", Internal=True, RemovableMedia=True, BusProtocol="SD"),
        ("info", "-plist", "disk4"): physical("disk4", MediaName="Card Reader"),
        ("info", "-plist", "disk5"): physical("disk5", WritableMedia=False),
    }

    def run(args, **kwargs):
        assert args[0] == "diskutil"
        return SimpleNamespace(stdout=plistlib.dumps(replies[args[1:]]))

    monkeypatch.setattr(sdcard_devices.subprocess, "run", run)
    assert sdcard_devices.discover_sdcard_devices("macos") == [
        SdcardDevice("/dev/rdisk2", 32_000_000_000, "SD", ""),
        SdcardDevice("/dev/rdisk4", 32_000_000_000, "USB", "Card Reader"),
    ]
    with pytest.raises(sdcard_devices.DeviceSelectionError, match="startup or system disk"):
        sdcard_devices.inspect_sdcard_device("/dev/rdisk0", "macos")
    assert sdcard_devices.inspect_sdcard_device("/dev/rdisk5", "macos", read_only=True).transport == "USB"


def test_failed_discovery_is_not_an_empty_inventory(monkeypatch):
    def run(*args, **kwargs):
        raise subprocess.CalledProcessError(1, args[0], stderr=b"fixture failure")

    monkeypatch.setattr(sdcard_devices.subprocess, "run", run)
    with pytest.raises(sdcard_devices.DeviceDiscoveryError, match="fixture failure"):
        sdcard_devices.discover_sdcard_devices("linux")


@pytest.mark.parametrize("total_new,state", [(1, "media_added"), (2, "multiple_media_added"), (0, "timed_out")])
@pytest.mark.parametrize("for_readback", [False, True])
def test_cli_reports_only_paths_added_after_baseline(monkeypatch, capsys, total_new, state, for_readback):
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    extra = ["--for-readback"] if for_readback else []
    args = parser.parse_args(["sdcard", "devices", "--wait-for-card", "1", *extra])
    args.output_format = "json"
    old = SdcardDevice("/dev/sda", 1, "USB", "existing")
    arrivals = [SdcardDevice(f"/dev/sd{letter}", 2, "USB", "new") for letter in "bc"[:total_new]]
    snapshots = iter([[old], [old, *arrivals]])

    def discover(_platform, *, read_only, **_kwargs):
        assert read_only is for_readback
        return next(snapshots)

    monkeypatch.setattr(sdcard, "discover_sdcard_devices", discover)
    clock = iter([0, 0, 0.5, 1])
    monkeypatch.setattr(sdcard, "time", SimpleNamespace(monotonic=lambda: next(clock), sleep=lambda _: None))
    assert args.func(args) == (1 if total_new == 0 else 0)
    output = capsys.readouterr()
    payload = json.loads(output.out)
    assert payload["state"] == state and payload["write_authorized"] is False
    assert payload.get("selection_scope") == ("readback" if for_readback else None)
    assert [disk["device"] for disk in payload["devices"]] == [disk.device for disk in arrivals]
    assert output.err == "Insert the card now.\n"
