# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""U-Boot environment binary builder.

Ported from dcentos/scripts/switch_firmware.py CRC32 logic.
Handles standard (4-byte CRC header) and redundant (5-byte: CRC + flags) formats.

S9 U-Boot env lives on mtd4 (512K), but only 128KB is used per environment copy.
"""

from __future__ import annotations

import struct

from dcent_toolbox.core.nand_layout import S9_UBOOT_ENV_SIZE

# U-Boot env size (128KB — standard for S9/S17/S19 Zynq). Canonical value lives
# in core.nand_layout so it can't drift from the install/backup path.
ENV_SIZE = S9_UBOOT_ENV_SIZE


def _build_crc32_table() -> list[int]:
    """Build CRC32 lookup table (computed once at module load)."""
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            if c & 1:
                c = 0xEDB88320 ^ (c >> 1)
            else:
                c = c >> 1
        table.append(c)
    return table


_CRC32_TABLE = _build_crc32_table()


def _crc32(data: bytes) -> int:
    """CRC32 matching U-Boot's crc32 implementation."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def parse_uboot_env(raw: bytes) -> tuple[dict[str, str], int]:
    """Parse a U-Boot environment binary.

    Args:
        raw: Raw bytes from NAND (at least ENV_SIZE bytes).

    Returns:
        (env_vars dict, header_size) where header_size is 4 (standard) or 5 (redundant).

    Raises:
        ValueError: If CRC doesn't match either format.
    """
    if len(raw) < 8:
        raise ValueError(f"Environment data too small: {len(raw)} bytes")

    stored_crc = struct.unpack("<I", raw[:4])[0]

    # Try standard format: CRC32(4) + data
    env_data = raw[4:ENV_SIZE]
    calc_crc = _crc32(env_data)
    header_size = 4

    if stored_crc != calc_crc:
        # Try redundant format: CRC32(4) + flags(1) + data
        env_data = raw[5:ENV_SIZE]
        calc_crc = _crc32(env_data)
        if stored_crc != calc_crc:
            raise ValueError(
                f"CRC mismatch: stored=0x{stored_crc:08X}, "
                f"calc_std=0x{_crc32(raw[4:ENV_SIZE]):08X}, "
                f"calc_red=0x{calc_crc:08X}"
            )
        header_size = 5

    # Parse null-terminated key=value pairs (double-null terminates)
    end_idx = env_data.find(b"\x00\x00")
    if end_idx < 0:
        end_idx = len(env_data)
    env_str = env_data[:end_idx + 1]
    vars_raw = [v for v in env_str.split(b"\x00") if v]

    env_vars: dict[str, str] = {}
    for v in vars_raw:
        v_str = v.decode("ascii", errors="replace")
        eq_pos = v_str.find("=")
        if eq_pos > 0:
            env_vars[v_str[:eq_pos]] = v_str[eq_pos + 1:]

    return env_vars, header_size


def build_uboot_env(
    env_vars: dict[str, str],
    header_size: int = 4,
    env_size: int = ENV_SIZE,
    flags_byte: bytes = b"\x00",
) -> bytes:
    """Build a U-Boot environment binary from key=value pairs.

    Args:
        env_vars: Environment variables to encode.
        header_size: 4 for standard, 5 for redundant format.
        env_size: Total env size (default 128KB).
        flags_byte: Flags byte for redundant format (preserved from original).

    Returns:
        Complete env binary (env_size bytes) with correct CRC32.
    """
    # Build null-separated key=value data with double-null terminator
    env_data = b""
    for key in sorted(env_vars.keys()):
        env_data += f"{key}={env_vars[key]}\x00".encode("ascii")
    env_data += b"\x00"

    # Pad to fill remaining space (0xFF = erased NAND)
    pad_size = env_size - header_size
    if len(env_data) > pad_size:
        raise ValueError(
            f"Environment data too large: {len(env_data)} bytes "
            f"(max {pad_size} for header_size={header_size})"
        )
    env_data = env_data + b"\xff" * (pad_size - len(env_data))

    # Compute CRC and build header
    crc = _crc32(env_data)
    if header_size == 5:
        return struct.pack("<I", crc) + flags_byte[:1] + env_data
    else:
        return struct.pack("<I", crc) + env_data


def build_install_env(
    firmware_slot: int,
    mac: str | None = None,
    hwid: str | None = None,
    existing_env: bytes | None = None,
) -> bytes:
    """Build a U-Boot env binary for a fresh DCENTos install.

    If existing_env is provided, patches it (preserving all existing vars).
    Otherwise builds a minimal env from scratch.

    Args:
        firmware_slot: 1 (mtd7) or 2 (mtd8).
        mac: MAC address to preserve (optional).
        hwid: Hardware ID to preserve (optional).
        existing_env: Raw env binary to patch (from nanddump of mtd4).

    Returns:
        Complete env binary ready to flash to mtd4.
    """
    if existing_env is not None:
        env_vars, header_size = parse_uboot_env(existing_env)
        # For redundant format, increment flags byte so U-Boot treats this
        # copy as newer than the stale copy (U-Boot uses highest flags value).
        if header_size == 5:
            flags_byte = bytes([(existing_env[4] + 1) & 0xFF])
        else:
            flags_byte = b"\x00"
    else:
        # Build minimal bootable env from scratch.
        # MUST include bootcmd/bootargs or U-Boot won't know how to boot.
        env_vars = {
            "bootcmd": "run nand_boot",
            "nand_boot": (
                "ubi part firmware${firmware} && "
                "ubi read 0x3000000 kernel && "
                "bootm 0x3000000"
            ),
            "bootargs": (
                "console=ttyPS0,115200 "
                "root=ubi0:rootfs rootfstype=squashfs "
                "ubi.mtd=firmware${firmware}"
            ),
            "ethact": "Gem.e000b000",
        }
        header_size = 4
        flags_byte = b"\x00"

    # Set firmware slot
    env_vars["firmware"] = str(firmware_slot)

    # Enable auto-recovery for the first boot into the new slot. The target
    # firmware becomes permanent only after S99upgrade confirms a healthy boot.
    env_vars["upgrade_stage"] = "0"
    env_vars.pop("first_boot", None)
    env_vars.pop("sd_boot", None)

    # Preserve identity data if provided
    if mac is not None:
        env_vars["ethaddr"] = mac
    if hwid is not None:
        env_vars["miner_hwid"] = hwid

    return build_uboot_env(env_vars, header_size, flags_byte=flags_byte)


# BraiinsOS 10-partition NAND layout for S9 Zynq
# Source: BraiinsOS stage1.sh CONTROL file + uboot_env.config
BRAIINS_MTDPARTS = (
    "mtdparts=pl35x-nand:"
    "512k(boot),"
    "2560k(uboot),"
    "2m(fpga1),"
    "2m(fpga2),"
    "512k(uboot_env),"
    "512k(miner_cfg),"
    "22m(recovery),"
    "95m(firmware1),"
    "95m(firmware2),"
    "36m(factory)"
)

# Full bootcmd chain from BraiinsOS uboot_env.config
_BRAIINS_BOOTCMD = (
    "run set_bootargs && run load_fpga && "
    "nand read ${load_addr} ${kernel_off} ${kernel_size} && "
    "bootm ${load_addr}"
)

_BRAIINS_BOOTARGS = (
    "console=ttyPS0,115200 root=/dev/ram0 r rootfstype=squashfs "
    "${mtdparts},256m@0x0(nand) earlyprintk"
)


def build_stock_transition_env(
    mac: str,
    hwid: str = "",
    miner_model: str = "Antminer S9",
    firmware_slot: int = 1,
    bitstream_off: int = 0x300000,
    bitstream_size: int = 0x282da,
    kernel_off: int = 0xB000000,
    kernel_size: int = 0x59db04,
    stage2_off: int = 0xBA00000,
    stage2_size: int = 0x1a14667,
) -> bytes:
    """Build a complete U-Boot env for transitioning stock S9 to 10-partition layout.

    This env is written to the NAND at offsets 0x700000 and 0x720000 within
    the stock mtd0 partition. On reboot, the new U-Boot reads this env and
    boots with the 10-partition mtdparts= layout.

    Args:
        mac: MAC address (e.g. "00:37:27:f9:5c:09"). MUST be preserved.
        hwid: Hardware ID string (usually same as MAC).
        miner_model: Model string (e.g. "Antminer S9").
        firmware_slot: Boot slot (1=mtd7, 2=mtd8).
        bitstream_off: FPGA bitstream offset in NAND.
        bitstream_size: FPGA bitstream size (will be updated by caller with real value).
        kernel_off: Kernel offset in NAND.
        kernel_size: Kernel size (will be updated by caller with real value).
        stage2_off: Stage2 offset in NAND.
        stage2_size: Stage2 size (will be updated by caller with real value).

    Returns:
        128KB env binary with CRC32 header, ready to nandwrite.
    """
    env_vars = {
        # Boot command chain
        "bootcmd": "run $modeboot",
        "modeboot": "nandboot",
        "set_bootargs": f"setenv bootargs {_BRAIINS_BOOTARGS}",
        "load_fpga": (
            "nand read ${load_addr} ${bitstream_off} ${bitstream_size} && "
            "unzip ${load_addr} ${bitstream_addr} && "
            "fpga loadb 0 ${bitstream_addr} ${filesize}"  # filesize set by unzip
        ),
        "nandboot": (
            "echo Copying FIT from NAND flash to RAM... && "
            "run uenv_load; "
            "test x${sd_boot} = xyes && run sdboot; "
            "run set_bootargs && run load_fpga && "
            "nand read ${load_addr} ${kernel_off} ${kernel_size} && "
            "bootm ${load_addr}"
        ),
        "sdboot": (
            "echo Copying FIT from SD to RAM... && "
            "run set_bootargs && run uenv_load; "
            "load mmc 0 ${load_addr} fit.itb && "
            "bootm ${load_addr}"
        ),
        "uenv_load": (
            "load mmc 0 ${load_addr} ${bootenv} && "
            "echo Loaded environment from ${bootenv} && "
            "env import -t ${load_addr} ${filesize}"
        ),

        # Memory addresses
        "load_addr": "0x3000000",
        "bitstream_addr": "0x100000",
        "bootenv": "uEnv.txt",

        # MTD partition layout (the key to 10-partition support)
        "mtdids": "nand0=pl35x-nand",
        "mtdparts": BRAIINS_MTDPARTS,

        # Firmware metadata
        "bitstream_off": f"0x{bitstream_off:x}",
        "bitstream_size": f"0x{bitstream_size:x}",
        "kernel_off": f"0x{kernel_off:x}",
        "kernel_size": f"0x{kernel_size:x}",
        "stage2_off": f"0x{stage2_off:x}",
        "stage2_size": f"0x{stage2_size:x}",
        "stage2_mtd": "10",
        "firmware": str(firmware_slot),

        # Miner identity (MUST preserve)
        "ethaddr": mac,
        "miner_hwid": hwid or mac,
        "miner_model": miner_model,

        # BraiinsOS flags
        "bos_auto_upgrade_enable": "0",

        # Clear any stock boot flags
        "ethact": "Gem.e000b000",
    }

    return build_uboot_env(env_vars, header_size=4)
