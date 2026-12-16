# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only observations of local cards and USB media for SD installers."""

from __future__ import annotations

import json
import os
import plistlib
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Callable
from xml.parsers.expat import ExpatError


@dataclass(frozen=True)
class SdcardDevice:
    device: str
    size_bytes: int
    transport: str
    model: str


class DeviceDiscoveryError(RuntimeError):
    """The host did not provide a usable disk inventory."""


class DeviceDiscoveryTimeout(DeviceDiscoveryError):
    """The inventory command ran out of time."""


class DeviceSelectionError(DeviceDiscoveryError):
    """The requested path did not qualify in the host inventory."""

    def __init__(self, reason: str, message: str):
        self.reason = reason
        super().__init__(message)


@dataclass
class _DiskInventory:
    candidates: list[SdcardDevice]
    startup_paths: set[str]


_LINUX_SYSTEM_MOUNTS = frozenset({"/", "/boot", "/boot/efi", "[SWAP]"})
_WINDOWS_BUSES = {"usb": "USB", "7": "USB", "sd": "SD", "12": "SD", "mmc": "MMC", "13": "MMC"}
_WINDOWS_INVENTORY = (
    "$ErrorActionPreference='Stop'; "
    "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); "
    "$disks=@(Get-Disk | Select-Object Number,Size,FriendlyName,IsBoot,IsSystem,"
    "BootFromDisk,IsOffline,IsReadOnly,@{Name='Bus';Expression={[string]$_.BusType}}); "
    "ConvertTo-Json -InputObject $disks -Compress"
)


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _has_system_mount(disk: dict) -> bool:
    return any(mount in _LINUX_SYSTEM_MOUNTS for mount in disk.get("mountpoints") or []) or any(
        _has_system_mount(child) for child in disk.get("children") or []
    )


def _linux_devices(raw: bytes, read_only: bool) -> _DiskInventory:
    disks = json.loads(raw)["blockdevices"]
    if not isinstance(disks, list):
        raise ValueError("missing block device list")
    devices = []
    startup = set()
    for disk in disks:
        path = _text(disk.get("path"))
        if disk.get("type") != "disk" or not path.startswith("/dev/"):
            continue
        if _has_system_mount(disk):
            startup.add(path)
            continue
        transport = _text(disk.get("tran")).lower()
        size = disk.get("size")
        if ((read_only or disk.get("ro") in (False, "0")) and type(size) is int and size > 0
                and (disk.get("rm") in (True, "1") or transport in {"usb", "sd"})):
            devices.append(SdcardDevice(path, size, transport.upper() or "removable", _text(disk.get("model"))))
    return _DiskInventory(devices, startup)


def _windows_devices(raw: bytes, read_only: bool) -> _DiskInventory:
    disks = json.loads(raw)
    if not isinstance(disks, list):
        raise ValueError("missing Windows disk list")
    devices = []
    startup = set()
    for disk in disks:
        number = disk.get("Number")
        if type(number) is not int or number < 0:
            continue
        path = rf"\\.\PhysicalDrive{number}"
        if any(disk.get(key) is True for key in ("IsBoot", "IsSystem", "BootFromDisk")):
            startup.add(path)
            continue
        bus = _WINDOWS_BUSES.get(str(disk.get("Bus", "")).strip().lower())
        size = disk.get("Size")
        if (bus and type(size) is int and size > 0
                and all(disk.get(key) is False for key in ("IsBoot", "IsSystem", "IsOffline"))
                and (read_only or disk.get("IsReadOnly") is False)):
            devices.append(SdcardDevice(path, size, bus, _text(disk.get("FriendlyName"))))
    return _DiskInventory(devices, startup)


def _macos_devices(command: Callable[..., bytes], read_only: bool) -> _DiskInventory:
    listing = plistlib.loads(command("diskutil", "list", "-plist", "physical"))["WholeDisks"]
    if not isinstance(listing, list) or any(not re.fullmatch(r"disk[0-9]+", item) for item in listing):
        raise ValueError("invalid macOS whole disk list")

    def disk_info(identifier: str) -> dict:
        return plistlib.loads(command("diskutil", "info", "-plist", identifier))

    root = disk_info("/")
    root_parent = root.get("ParentWholeDisk")
    root_disks = {root_parent}
    if root_parent not in listing:
        container = root.get("APFSContainerReference") or root_parent
        if not isinstance(container, str) or not re.fullmatch(r"disk[0-9]+", container):
            raise ValueError("could not identify the macOS startup disk")
        stores = disk_info(container).get("APFSPhysicalStores")
        if not isinstance(stores, list) or not stores:
            raise ValueError("could not identify the macOS startup disk's physical stores")
        for record in stores:
            store = record.get("APFSPhysicalStore")
            if not isinstance(store, str) or not re.fullmatch(r"disk[0-9]+(?:s[0-9]+)*", store):
                raise ValueError("invalid macOS startup physical store")
            parent = disk_info(store).get("ParentWholeDisk")
            if parent not in listing:
                raise ValueError("could not identify the macOS startup disk's parent")
            root_disks.add(parent)

    devices = []
    for identifier in listing:
        if identifier in root_disks:
            continue
        disk = disk_info(identifier)
        bus = _text(disk.get("BusProtocol"))
        size = disk.get("TotalSize")
        if (disk.get("DeviceIdentifier") == identifier and disk.get("WholeDisk") is True
                and (read_only or disk.get("WritableMedia") is True) and type(size) is int and size > 0
                and (disk.get("RemovableMedia") is True
                     or (disk.get("Internal") is False and bus.casefold() == "usb"))):
            devices.append(SdcardDevice(f"/dev/r{identifier}", size, bus or "removable", _text(disk.get("MediaName"))))
    return _DiskInventory(devices, {f"/dev/r{identifier}" for identifier in listing if identifier in root_disks})


def _inventory(platform: str, timeout: float, read_only: bool) -> _DiskInventory:
    deadline = time.monotonic() + timeout

    def command(*args: str) -> bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DeviceDiscoveryTimeout("Host disk inventory did not finish before its timeout.")
        try:
            return subprocess.run(args, check=True, capture_output=True, timeout=remaining).stdout
        except subprocess.TimeoutExpired as exc:
            raise DeviceDiscoveryTimeout(f"{args[0]} timed out while reading disk metadata.") from exc
        except (OSError, subprocess.CalledProcessError) as exc:
            detail = getattr(exc, "stderr", b"") or b""
            message = detail.decode("utf-8", errors="replace").strip() or str(exc)
            raise DeviceDiscoveryError(f"{args[0]} could not read disk metadata: {message[:250]}") from exc

    try:
        if platform == "windows":
            inventory = _windows_devices(command(
                "powershell", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_INVENTORY,
            ), read_only)
        elif platform == "macos":
            inventory = _macos_devices(command, read_only)
        elif platform == "linux":
            inventory = _linux_devices(command(
                "lsblk", "--bytes", "--json", "--paths", "--tree", "--output",
                "PATH,TYPE,RM,RO,TRAN,SIZE,MODEL,MOUNTPOINTS",
            ), read_only)
        else:
            raise DeviceDiscoveryError(f"Disk discovery is unavailable on {platform}.")
    except (ValueError, TypeError, AttributeError, KeyError, plistlib.InvalidFileException, ExpatError) as exc:
        raise DeviceDiscoveryError(f"Malformed {platform} disk inventory: {exc}") from exc
    paths = {disk.device for disk in inventory.candidates}
    if len(paths) != len(inventory.candidates) or paths & inventory.startup_paths:
        raise DeviceDiscoveryError("Host disk inventory returned duplicate raw device paths.")
    return inventory


def discover_sdcard_devices(platform: str, *, timeout: float = 15.0,
                           read_only: bool = False) -> list[SdcardDevice]:
    """List candidate whole devices from OS metadata within a single time budget."""
    return sorted(_inventory(platform, timeout, read_only).candidates, key=lambda disk: disk.device)


def inspect_sdcard_device(device: str, platform: str, *, read_only: bool = False) -> SdcardDevice:
    """Match an explicit whole-device path without opening the raw device."""
    inventory = _inventory(platform, 15.0, read_only)

    def path_key(path: str) -> str:
        if platform == "windows":
            return path.casefold()
        if platform == "linux":
            return os.path.realpath(path)
        return path

    target = path_key(device)
    if target in {path_key(path) for path in inventory.startup_paths}:
        raise DeviceSelectionError("startup_disk", f"Device {device} is a startup or system disk.")
    for candidate in inventory.candidates:
        if target == path_key(candidate.device):
            return candidate
    if read_only:
        raise DeviceSelectionError("not_readback_candidate", f"Device {device} is not a whole SD or USB candidate.")
    raise DeviceSelectionError("not_writable_candidate", f"Device {device} is not a whole writable SD or USB candidate.")
