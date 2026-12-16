# SPDX-License-Identifier: GPL-3.0-only
"""Shared ePIC UMC SD guard and Linux root handoff."""

import re
from uuid import NAMESPACE_URL, uuid5

from .current_sd_copy import _need


ROOT_IMAGE = "epic-umc-rootfs.ext2"
ROOT_BYTES = 48 * 1024**2
ROOT_PARTITION = 4
ROOT_LBA, ROOT_SECTORS = 6178, 524288
ROOT_GUID = str(uuid5(NAMESPACE_URL, "https://d-central.tech/dcentos/epic-umc-source-sd/v1/rootfs"))
BOARD_FILENAME = "stm32mp153a-gpio-only-mx.dtb"
SD_CONTROLLER = "/soc/mmc@58005000"
EMMC_CONTROLLER = "/soc/mmc@58007000"
ALIASES = {"mmc0": SD_CONTROLLER, "mmc1": EMMC_CONTROLLER}
MOUNT_ARGS = (f"root=PARTUUID={ROOT_GUID} rootwait rootfstype=ext4 ro init=/sbin/init "
              "console=ttySTM0,115200 dcent.epic_root=umc-v1284")
QEMU_MOUNT_ARGS = ("root=/dev/ram0 rootfstype=ext4 ro init=/sbin/init panic=2 ramdisk_size=65536 "
                   "dcent.epic_root=umc-v1284 dcent.epic_qemu=1")
RAM_HANDOFF = "verified-sd-ram-block"
RAM_ROOT_ARGS = ("root=/dev/ram0 rootfstype=ext4 ro init=/sbin/init ramdisk_size=49152 "
                 "dcent.epic_root=umc-v1284 dcent.epic_ram_root=1")
NATIVE_DDR_BASE, QEMU_DDR_BASE, DDR_BYTES = 0xC0000000, 0x40000000, 256 * 1024**2
CMA_BYTES = 64 * 1024**2
OPTEE_OFFSET, OPTEE_BYTES = 0x0F800000, 8 * 1024**2
# Same offsets as the STM32 environment's kernel, FDT and ramdisk addresses.
BOOT_WINDOWS = (
    ("kernel_addr_r", 0x02000000, 16 * 1024**2),
    ("fdt_addr_r", 0x06000000, 2 * 1024**2),
    ("ramdisk_addr_r", 0x06400000, ROOT_BYTES),
)


def verify_native_memory(tree):
    """Check the pinned board's DDR bank and fixed reserved-memory extents."""
    _need(tree.u32_cells("/memory@c0000000", "reg") == (NATIVE_DDR_BASE, DDR_BYTES)
          and tree.u32_cells("/reserved-memory/optee@ce000000", "reg") == (NATIVE_DDR_BASE + OPTEE_OFFSET, OPTEE_BYTES)
          and tree.u32_cells("/reserved-memory/linux,cma", "size") == (CMA_BYTES,),
          "Expected the ePIC UMC DDR, OP-TEE and CMA layout")
    ranges = [(item.address, item.size, "FDT reserve map") for item in tree.reservations]
    prefix = "/reserved-memory/"
    for node in tree.nodes:
        relative = node.path.removeprefix(prefix)
        if relative == node.path or "/" in relative or node.property("reg") is None:
            continue
        cells = tree.u32_cells(node.path, "reg")
        _need(len(cells) % 2 == 0, f"Invalid memory reservations for {node.path}")
        ranges.extend((start, length, node.path) for start, length in zip(cells[::2], cells[1::2]))
    for start, length, label in ranges:
        for _, offset, size in BOOT_WINDOWS:
            lower = NATIVE_DDR_BASE + offset
            _need(not length or lower + size <= start or start + length <= lower,
                  f"Boot window overlaps {label}")


def _digest_argument(pin):
    value = pin["sha256"]
    _need(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), "Invalid boot digest")
    return value


def _media_checks(report, *, qemu, root_address):
    root, files = report["management_root"], report["files"]
    _need(root["kernel_bootargs"] == MOUNT_ARGS and root["root_partition_guid"] == ROOT_GUID
          and files[ROOT_IMAGE]["bytes"] == ROOT_BYTES, "Management root differs from the removable SD contract")
    if qemu:
        device, identify = "virtio", ["virtio scan", "virtio dev 0"]
    else:
        device, identify = "mmc", ['test "${boot_device}" = mmc', 'test "${boot_instance}" = 0', "fdt addr -c",
                                   "fdt get value dcent_sd /aliases mmc0",
                                   f'test "${{dcent_sd}}" = {SD_CONTROLLER}', "mmc dev 0"]
    primary = f"{device} 0:{ROOT_PARTITION}"
    checks = [*identify, f"part uuid {primary} dcent_uuid", f'test "${{dcent_uuid}}" = {ROOT_GUID}',
              f"part start {device} 0 {ROOT_PARTITION} dcent_start", f'itest.l "${{dcent_start}}" == 0x{ROOT_LBA:x}',
              f"part size {device} 0 {ROOT_PARTITION} dcent_sectors", f'itest.l "${{dcent_sectors}}" == 0x{ROOT_SECTORS:x}',
              f"part list {device} 0 -bootable dcent_bootable", f'test "${{dcent_bootable}}" = {ROOT_PARTITION}',
              f"{device} read {root_address} 0x{ROOT_LBA:x} 0x{ROOT_BYTES // 512:x}",
              f"hash -v sha256 {root_address} 0x{ROOT_BYTES:x} {_digest_argument(files[ROOT_IMAGE])}"]
    for filename, address, limit in (("boot/zImage", "kernel_addr_r", 16 * 1024**2),
                                     (f"boot/{BOARD_FILENAME}", "fdt_addr_r", 128 * 1024)):
        pin = root["verified_files"][filename]
        size = pin["bytes"]
        _need(type(size) is int and 0 < size <= limit, f"Unbounded loading size for /{filename}")
        checks.extend((f"ext4load {primary} ${{{address}}} /{filename} 0x{size + 1:x}",
                       f'itest.l "${{filesize}}" == 0x{size:x}',
                       f"hash -v sha256 ${{{address}}} 0x{size:x} {_digest_argument(pin)}"))
    return checks


def boot_command(report, *, qemu=False):
    """Generate compatible old commands and the new verified RAM-root handoff."""
    ram = report.get("root_handoff") == RAM_HANDOFF
    checks = _media_checks(report, qemu=qemu, root_address="${ramdisk_addr_r}" if ram or qemu else "${kernel_addr_r}")
    setup = ""
    if ram:
        base = QEMU_DDR_BASE if qemu else NATIVE_DDR_BASE
        setup = "".join(f"setenv {name} 0x{base + offset:x}; " for name, offset, _ in BOOT_WINDOWS)
        setup += "setenv initrd_high 0xffffffff; "
        bootargs = RAM_ROOT_ARGS + (" console=ttyAMA0,115200" if qemu else " console=ttySTM0,115200")
        if qemu:
            bootargs += f" cma={CMA_BYTES // 1024**2}M panic=2 dcent.epic_qemu=1"
    elif qemu:
        setup = "setenv kernel_addr_r 0x40400000; setenv ramdisk_addr_r 0x48000000; setenv fdt_addr_r 0x46000000; "
        bootargs = QEMU_MOUNT_ARGS
    else:
        bootargs = MOUNT_ARGS
    if qemu:
        checks.extend(("fdt addr ${fdtcontroladdr}", "fdt move ${fdtcontroladdr} ${fdt_addr_r} 0x200000", "fdt resize 0x1000"))
        if ram:
            checks.append(f"fdt rsvmem add 0x{QEMU_DDR_BASE + OPTEE_OFFSET:x} 0x{OPTEE_BYTES:x}")
    checks.append(f"setenv bootargs {bootargs}")
    marker = "DCENT_EPIC_SD_VALIDATED_MANAGEMENT" if qemu else "DCENT_EPIC_SD_KERNEL_ADMITTED"
    initrd = f"${{ramdisk_addr_r}}:0x{ROOT_BYTES:x}" if ram or qemu else "-"
    return (setup + f"if {' && '.join(checks)}; then echo {marker}; "
            f"bootz ${{kernel_addr_r}} {initrd} ${{fdt_addr_r}}; fi; echo DCENT_EPIC_SD_NO_HANDOFF")
