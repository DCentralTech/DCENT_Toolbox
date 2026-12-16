# SPDX-License-Identifier: GPL-3.0-only
"""Nano 3S SDK full-image geometry and the low-level verified KBURN transaction.

Caller owns starting-layout, loader, recovery and signed-image admission. This
module has no USB discovery, reboot, credential handling or public install route.
"""
from __future__ import annotations

from typing import Callable

from .kdimg import KdImage


MIB = 1 << 20
# SDK 07fe73fa, product/k230/miner/avalon-home/nano3s genimage/OTA config.
# Each SDK entry's erase_size names its entire physical window.
WINDOWS = {
    "uboot_spl_a": (0, MIB // 2), "uboot_spl_b": (MIB // 2, MIB // 2),
    "uboot_a": (MIB, 2 * MIB), "uboot_b": (3 * MIB, 2 * MIB),
    "uboot_env_a": (5 * MIB, MIB // 2), "uboot_env_b": (11 * MIB // 2, MIB // 2),
    "rtt_a": (6 * MIB, 4 * MIB), "rtt_b": (10 * MIB, 4 * MIB),
    "linux_a": (14 * MIB, 8 * MIB), "linux_b": (22 * MIB, 8 * MIB),
    "rootfs_a": (30 * MIB, 48 * MIB), "rootfs_b": (78 * MIB, 48 * MIB),
    "app_a": (126 * MIB, 14 * MIB), "app_b": (140 * MIB, 14 * MIB),
    "data": (200 * MIB, 56 * MIB),
}
# Complete each write and readback before starting its successor. Boot stages
# are replaced last. Cross-layout stock fallback needs separate donor evidence.
ORDER = tuple(f"{name}_{slot}" for name in
              ("app", "rootfs", "linux", "rtt", "uboot_env", "uboot", "uboot_spl")
              for slot in ("b", "a"))
PROFILE = "nano3s-sdk-full-window-readback-r1"


def execution_fact(parts):
    parts = tuple(parts)
    expected = {name: WINDOWS[name] for name in ORDER}
    geometry = {p.name: (p.nand_offset, p.erase_size) for p in parts}
    if len(parts) != len(expected) or geometry != expected:
        raise ValueError("incomplete or unexpected Nano 3S SDK system windows")
    for p in parts:
        limit = p.erase_size - MIB if p.name.startswith(("rootfs_", "app_")) else p.erase_size
        if p.max_size != limit or not 0 < p.content_size == p.part_size <= limit:
            raise ValueError(f"invalid Nano 3S SDK payload extent for {p.name}")
    return {"profile": PROFILE, "model": "nano3s", "write_order": list(ORDER),
            "destructive_order": "per-window-erase-write-verify-boot-stages-last",
            "erase_windows": [{"name": name, "offset": WINDOWS[name][0], "size": WINDOWS[name][1]}
                              for name in ORDER],
            "readback": {"required": True, "comparison": "full-physical-window-including-erased-tail",
                         "maximum_request_bytes": 256 * 1024},
            "protected_data": {"offset": WINDOWS["data"][0], "size": WINDOWS["data"][1]},
            "selector_commit": "none", "automatic_fallback_proven": False,
            "active_slot_disturbance_gate": None, "live_power_loss_atomicity_proven": False}


def program_system_windows(image: KdImage, transport, *, capacity: int, admit: Callable[[], None],
                           on_verified: Callable[[str, int, int], None]) -> None:
    """Run an admitted transaction. ANY incomplete verification aborts before reboot."""
    parts = {p.name: p for p in image.partitions}
    if (image.chip_info, image.board_info, image.version, image.flag, image.image_info) != (
            "K230", "K230_nano3s", 2, 0, "v1.1.0"):
        raise ValueError("unexpected Nano 3S SDK image identity")
    if len(parts) != len(image.partitions) or set(parts) != set(WINDOWS):
        raise ValueError("unexpected Nano 3S SDK partition table")
    data = parts["data"]
    if (data.nand_offset, data.erase_size) != WINDOWS["data"] or capacity != 256 * MIB:
        raise ValueError("incompatible Nano 3S SDK data window or medium capacity")
    if data.max_size != data.erase_size - MIB or not 0 < data.part_size == data.content_size <= data.max_size:
        raise ValueError("incompatible Nano 3S SDK data payload")
    fact = execution_fact(parts[name] for name in ORDER)
    block = transport.block_size
    read_limit = fact["readback"]["maximum_request_bytes"]
    if block != 2048 or not callable(getattr(transport, "read_lba", None)):
        raise ValueError("Nano 3S SDK requires 2 KiB NAND pages and bounded readback")
    image.verify_all()
    admit()
    for name in ORDER:
        part = parts[name]
        payload = image.read_part_data(part)
        padded = payload.ljust((len(payload) + block - 1) // block * block, b"\xff")
        transport.erase(part.nand_offset, part.erase_size)
        transport.write_image(padded, part.nand_offset)
        for pos in range(0, part.erase_size, read_limit):
            size = min(read_limit, part.erase_size - pos)
            expected = payload[pos:pos + size].ljust(size, b"\xff")
            if transport.read_lba(part.nand_offset + pos, size) != expected:
                raise ValueError(f"{name} readback mismatch at physical offset {part.nand_offset + pos:#x}")
        on_verified(name, len(padded), part.erase_size)
